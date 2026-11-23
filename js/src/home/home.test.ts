// The home part (contract 1.21 section 9) against the real server part as its operator (the test kit's stores and keys).
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createLoginBilling, createHandler, MemoryStorage } from "../server/index.js";
import { createTestKit } from "../testing/index.js";
import { createHomePart, createHomeHandler, HomeError, type HomeState, type HomeStore } from "./index.js";
import { guard } from "./guard.js";

const BUNDLE = "dev.example.app";
const HOME = "https://home.example:8443";
let clock = Date.parse("2026-11-22T00:00:00Z");
const now = () => clock;
const kit = await createTestKit({ now });
let operatorDown = false;

const lb = createLoginBilling({
  signIn: { apple: [BUNDLE] }, stores: { apple: kit.appleStore(BUNDLE) },
  products: [{ productId: "monthly", store: "apple", kind: "subscription" }],
  kKey: new Uint8Array(32).fill(7), passKeys: { current: { id: "k1", key: new Uint8Array(32).fill(9) } },
  storage: new MemoryStorage(now), fetch: kit.fetch, now, limits: { "prove/take": { limit: 1000, windowSeconds: 60 }, "prove/start": { limit: 1000, windowSeconds: 60 }, "ticket/check": { limit: 1000, windowSeconds: 60 } },
});
const operator = createHandler(lb, { prefix: "/auth/v1" });
const opFetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
  if (operatorDown) throw new TypeError("network down");
  return (await operator.handle(new Request(input as string, init))) ?? new Response("", { status: 404 });
}) as typeof fetch;

class MemStore implements HomeStore {
  doc: HomeState | undefined;
  failing = false;
  loads = 0;
  async load() { this.loads++; if (this.failing) throw new Error("disk"); return this.doc && structuredClone(this.doc); }
  async save(s: HomeState) { if (this.failing) throw new Error("disk"); this.doc = structuredClone(s); }
}

let store: MemStore;
let home: ReturnType<typeof createHomePart>;
// The operator is shared by the tests, and a stop-all-others there outlives a test: each test has its own owner.
let OWNER = "owner";
let owners = 0;
beforeEach(() => {
  OWNER = "owner-" + owners++;
  clock = Date.parse("2026-11-22T00:00:00Z");
  operatorDown = false;
  store = new MemStore();
  home = createHomePart({ operator: "https://op.example/auth/v1", store, fetch: opFetch, now });
});

const code = (c: string) => (e: unknown) => e instanceof HomeError && e.code === c;
let txs = 7000;
/** A phone of sub with a live subscription: a store pass at the operator. */
async function phone(sub: string, paid = true) {
  const k = await lb.deriveK("apple", sub);
  const receipts = [];
  if (paid) {
    const tx = String(txs++);
    kit.apple.transactions[tx] = { transactionId: tx, originalTransactionId: tx, productId: "monthly", bundleId: BUNDLE, appAccountToken: k, type: "Auto-Renewable Subscription", expiresDate: clock + 30 * 86_400_000 };
    kit.apple.status[tx] = 1;
    receipts.push({ store: "apple" as const, transactionId: tx });
  }
  const { nonce } = await lb.signInNonce();
  return lb.signIn({ provider: "apple", idToken: await kit.appleIdToken({ aud: BUNDLE, sub, nonce }), nonce, receipts });
}
/** What an app does: a nonce from the home server, a proof code at the operator for this audience, the proof posted home. */
async function proofInput(pass: string, extra: Record<string, unknown> = {}, audience = HOME) {
  const { nonce } = await home.nonce("peer-a");
  const { code: c } = await lb.proveStart(pass, { audience, nonce, ticketFor: "push-hash" });
  return { code: c, audience, nonce, kind: "android", ticketFor: "push-hash", ...extra };
}
async function bound(sub = OWNER) {
  const p = await phone(sub);
  const { code: setup } = await home.setupCode();
  const r = await home.prove(await proofInput(p.pass, { setupCode: setup }), "peer-a");
  return { p, r };
}

test("home: the first binding needs the setup code, registers the audience, binds the owner and is enforced for good", async () => {
  assert.deepEqual(await home.status(), { capability: "login-billing-home/1", bound: false, enforced: false });
  const p = await phone(OWNER);
  await assert.rejects(home.prove(await proofInput(p.pass), "peer-a"), code("SETUP_CODE_REQUIRED"));
  await home.setupCode();
  await assert.rejects(home.prove(await proofInput(p.pass, { setupCode: "wrong" }), "peer-a"), code("LOGIN_CODE_INVALID"));
  const { code: setup } = await home.setupCode();
  const r = await home.prove(await proofInput(p.pass, { setupCode: setup }), "peer-a");
  assert.equal(r.token.length, 43);
  assert.deepEqual(r.entitlements.map((e) => e.productId), ["monthly"]);
  assert.deepEqual(await home.status(), { capability: "login-billing-home/1", bound: true, enforced: true });
  assert.deepEqual(await home.addresses(), [HOME]);
  assert.equal(JSON.stringify(store.doc).includes(r.token), false, "only the token's hash is kept");
});

test("home: a later login of the owner; a stranger, another audience, a stale or forged nonce are refused with nothing kept", async () => {
  await bound();
  const later = await phone(OWNER);
  assert.ok((await home.prove(await proofInput(later.pass), "peer-a")).token);
  const n = (await home.sessions()).length;
  const stranger = await phone("someone-else");
  await assert.rejects(home.prove(await proofInput(stranger.pass), "peer-b"), code("NOT_OWNER_ACCOUNT"));
  assert.equal((await home.sessions()).length, n, "nothing kept of the stranger");
  await assert.rejects(home.prove(await proofInput(later.pass, {}, "https://lure.example"), "peer-a"), code("AUDIENCE_UNKNOWN"));
  const stale = await proofInput(later.pass);
  clock += 121_000;
  await assert.rejects(home.prove(stale, "peer-a"), code("NONCE_INVALID"));
  const forged = await proofInput(later.pass);
  await assert.rejects(home.prove({ ...forged, nonce: forged.nonce.slice(0, -2) + "AA" }, "peer-a"), code("NONCE_INVALID"));
  // A proof code made for another audience is refused by the operator (and spent): the home part never tries a second audience.
  const lured = await proofInput(later.pass, {}, "https://lure.example");
  await assert.rejects(home.prove({ ...lured, audience: HOME }, "peer-a"), code("PROOF_REFUSED"));
});

test("home handler: probe, nonce, prove, reprove with the bearer, sessions, the end of one's own, 401 only when unknown", async () => {
  const handle = createHomeHandler(home);
  const { p, r } = await bound();
  const bearer = { authorization: "Bearer " + r.token };
  const probe = JSON.parse((await handle({ method: "GET", path: "session", headers: bearer })).body);
  assert.equal(probe.session.state, "active");
  const { nonce } = JSON.parse((await handle({ method: "POST", path: "login/nonce", headers: {}, body: "{}", peer: "x" })).body);
  const { code: c } = await lb.proveStart(p.pass, { audience: HOME, nonce, ticketFor: "push-hash" });
  const re = await handle({ method: "POST", path: "session/prove", headers: bearer, body: JSON.stringify({ code: c, audience: HOME, nonce }) });
  assert.equal(re.status, 200);
  assert.equal((await handle({ method: "POST", path: "session/prove", headers: bearer, body: JSON.stringify({ code: c, audience: HOME, nonce }) })).status, 403, "a spent proof code");
  const list = JSON.parse((await handle({ method: "GET", path: "sessions", headers: bearer })).body);
  assert.equal(list.sessions.length, 1);
  assert.equal(list.sessions[0].current, true);
  const end = await handle({ method: "DELETE", path: "sessions/" + r.sessionId, headers: bearer });
  assert.deepEqual(end.events, [{ type: "session.ended", sessionId: r.sessionId }]);
  assert.equal((await handle({ method: "GET", path: "sessions", headers: bearer })).status, 401);
  assert.equal((await handle({ method: "POST", path: "login/prove", headers: {}, body: "not json" })).status, 400);
});

test("home guard: the published set answers the session, none, or cannot judge for an unknown version", async () => {
  const { r } = await bound();
  const set = home.publishedSet();
  assert.deepEqual(await guard(set, { authorization: "Bearer " + r.token }), { sessionId: r.sessionId });
  assert.deepEqual(await guard(set, { authorization: "Bearer not-a-token" }), { none: true });
  assert.deepEqual(await guard(set, {}), { none: true });
  assert.deepEqual(await guard({ v: 2, hashes: set.hashes }, { authorization: "Bearer " + r.token }), { cannotJudge: true });
});

test("home: entitlement from memory only; pushTicket by session or by value", async () => {
  const { r } = await bound();
  const loads = store.loads;
  assert.deepEqual(home.entitlement({ sessionId: r.sessionId }).state, "active");
  assert.equal(home.entitlement({ sessionId: "nope" }).state, "none");
  assert.equal(store.loads, loads, "no storage read");
  const t = home.pushTicket({ value: "push-hash" });
  assert.ok(t && t.value === "push-hash" && t.ticket.startsWith("t1."));
  assert.deepEqual(home.pushTicket({ sessionId: r.sessionId }), t);
  assert.ok((await lb.ticketCheck({ ticket: t!.ticket })).entitlements.length);
});

test("home sweep: a stop from the phone ends the session at the next due check; no answer keeps it; idle 14 days ends", async () => {
  const { r } = await bound();
  // Not due yet: nothing asked.
  assert.deepEqual((await home.sweep({ used: [r.sessionId] })).events, []);
  // The operator cannot be reached: the session stays (no end by the part's own clock), also past the default window it only reads unknown.
  clock += 11 * 60_000;
  operatorDown = true;
  assert.deepEqual((await home.sweep({ used: [r.sessionId] })).events, []);
  assert.equal(home.entitlement({ sessionId: r.sessionId }).state, "active");
  clock += 25 * 3_600_000;
  assert.deepEqual((await home.sweep({ used: [r.sessionId] })).events, [{ type: "entitlement.changed", sessionId: r.sessionId, state: "unknown" }]);
  assert.equal((await home.sessions()).length, 1, "never ended for lack of an answer");
  // The person stops all others from another phone: at the next check that gets through, the session ends.
  operatorDown = false;
  clock += 1000;
  const { nonce } = await lb.signInNonce();
  await lb.signIn({ provider: "apple", idToken: await kit.appleIdToken({ aud: BUNDLE, sub: OWNER, nonce }), nonce, stopOthers: true });
  assert.deepEqual((await home.sweep({ used: [r.sessionId] })).events, [{ type: "session.ended", sessionId: r.sessionId }]);
  assert.equal((await home.sessions()).length, 0);
  // Idle 14 days.
  const p = await phone(OWNER);
  const s2 = await home.prove(await proofInput(p.pass), "peer-a");
  clock += 15 * 86_400_000;
  assert.deepEqual((await home.sweep({})).events, [{ type: "session.ended", sessionId: s2.sessionId }]);
});

test("home sweep: cannotJudgeMs \"no limit\" keeps the last answer however long the operator is away", async () => {
  home = createHomePart({ operator: "https://op.example/auth/v1", store, fetch: opFetch, now, cannotJudgeMs: "no limit" });
  const { r } = await bound();
  operatorDown = true;
  for (let i = 0; i < 5; i++) { clock += 2 * 86_400_000; await home.sweep({ used: [r.sessionId] }); }
  assert.equal(home.entitlement({ sessionId: r.sessionId }).state, "active");
});

test("home console: issue, login, list, revoke; a console-owned server; resetOwner leaves it enforced and unbound", async () => {
  const handle = createHomeHandler(home);
  const { code: c } = await home.consoleIssue();
  const login = await handle({ method: "POST", path: "login/console", headers: {}, body: JSON.stringify({ code: c }), peer: "host" });
  assert.equal(login.status, 200);
  const { token, sessionId } = JSON.parse(login.body);
  assert.deepEqual(await home.status(), { capability: "login-billing-home/1", bound: true, enforced: true });
  assert.equal((await handle({ method: "POST", path: "login/console", headers: {}, body: JSON.stringify({ code: c }) })).status, 403, "a console code is used once");
  const added = await handle({ method: "POST", path: "addresses", headers: { authorization: "Bearer " + token }, body: JSON.stringify({ address: HOME }) });
  assert.deepEqual(JSON.parse(added.body).addresses, [HOME]);
  // A console session binds an account by a proof (no setup code needed).
  const p = await phone(OWNER);
  const viaConsole = await handle({ method: "POST", path: "login/prove", headers: { authorization: "Bearer " + token }, body: JSON.stringify(await proofInput(p.pass)) });
  assert.equal(viaConsole.status, 200);
  assert.equal((await home.consoleList()).length, 1);
  await home.consoleRevoke(sessionId);
  assert.equal((await home.consoleList()).length, 0);
  const ended = await home.resetOwner();
  assert.equal(ended.length, 1);
  assert.deepEqual(await home.status(), { capability: "login-billing-home/1", bound: false, enforced: true });
});

test("home: a store that cannot be read answers 503 SESSION_STORE_UNAVAILABLE and recovers by itself", async () => {
  const handle = createHomeHandler(home);
  store.failing = true;
  const r = await handle({ method: "GET", path: "session", headers: {} });
  assert.equal(r.status, 503);
  assert.equal(JSON.parse(r.body).error, "SESSION_STORE_UNAVAILABLE");
  store.failing = false;
  assert.equal((await handle({ method: "GET", path: "session", headers: {} })).status, 200);
});

test("home caps: per peer on nonce and prove; a session's reprove is never held back", async () => {
  for (let i = 0; i < 30; i++) await home.nonce("flood");
  await assert.rejects(home.nonce("flood"), code("LOGIN_RATE_LIMITED"));
  assert.ok(await home.nonce("someone-else"), "another peer is not affected");
  const { p, r } = await bound();
  for (let i = 0; i < 12; i++) {
    const { nonce } = await home.nonce("peer-" + i);
    const { code: c } = await lb.proveStart(p.pass, { audience: HOME, nonce, ticketFor: "push-hash" });
    await home.reprove(r.sessionId, { code: c, audience: HOME, nonce });
  }
  // Cheap checks first: a garbage proof from a stranger never counts against anyone.
  for (let i = 0; i < 20; i++) await assert.rejects(home.prove({ code: "x", audience: HOME, nonce: "n", kind: "android" }, "peer-a"), code("LOGIN_INPUT_INVALID"));
});

test("home: the part prints nothing (no console call in its code)", async () => {
  const { readdirSync, readFileSync } = await import("node:fs");
  const dir = new URL("./", import.meta.url);
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".js") && !n.endsWith(".test.js"))) {
    assert.ok(!/\bconsole\./.test(readFileSync(new URL(f, dir), "utf8")), f);
  }
});

test("1.0.2 F3: a nonce asked with a valid session is never held back by the peer cap", async () => {
  const handle = createHomeHandler(home);
  const { r } = await bound();
  const ask = async (headers: Record<string, string>) => (await handle({ method: "POST", path: "login/nonce", headers, body: "{}", peer: "shared-nat" })).status;
  for (let i = 0; i < 30; i++) await ask({});
  assert.equal(await ask({}), 429, "a stranger behind the same address is capped");
  assert.equal(await ask({ authorization: "Bearer " + r.token }), 200, "the owner's session still gets its nonce");
  assert.equal(await ask({ authorization: "Bearer not-a-session" }), 429);
});

test("1.0.2 F4: of two parallel first proofs with the right setup code exactly one binds; the other keeps nothing", async () => {
  const a = await phone(OWNER), b = await phone("intruder-" + owners);
  const { code: setup } = await home.setupCode();
  const inA = await proofInput(a.pass, { setupCode: setup }), inB = await proofInput(b.pass, { setupCode: setup });
  const results = await Promise.allSettled([home.prove(inA, "peer-a"), home.prove(inB, "peer-b")]);
  assert.equal(results.filter((x) => x.status === "fulfilled").length, 1);
  assert.ok(results.some((x) => x.status === "rejected" && code("LOGIN_CODE_INVALID")(x.reason)));
  assert.equal((await home.sessions()).length, 1);
});

test("1.0.2 F4: a setup code is spent by the first proof that presents it, whatever the operator answers; setup.needed then; a wrong code spends nothing", async () => {
  const handle = createHomeHandler(home);
  const p = await phone(OWNER);
  const { code: setup } = await home.setupCode();
  await assert.rejects(home.prove(await proofInput(p.pass, { setupCode: "wrong-code" }), "peer-a"), code("LOGIN_CODE_INVALID"));
  const first = await proofInput(p.pass, { setupCode: setup });
  operatorDown = true;
  const down = await handle({ method: "POST", path: "login/prove", headers: {}, body: JSON.stringify(first), peer: "peer-a" });
  assert.equal(down.status, 503);
  assert.deepEqual(down.events, [{ type: "setup.needed" }], "the product shows a new code");
  operatorDown = false;
  await assert.rejects(home.prove(await proofInput(p.pass, { setupCode: setup }), "peer-a"), code("LOGIN_CODE_INVALID"), "presented once, refused the second time");
  assert.equal((await home.status()).bound, false);
  const { code: fresh } = await home.setupCode();
  assert.ok((await home.prove(await proofInput(p.pass, { setupCode: fresh }), "peer-a")).token);
});

test("1.0.2: a valid session asking for what it may not do gets 403 FORBIDDEN and keeps its token; the console-code form is checked before the cap", async () => {
  const handle = createHomeHandler(home);
  const { r } = await bound();
  const bearer = { authorization: "Bearer " + r.token };
  const del = await handle({ method: "DELETE", path: "addresses", headers: bearer, body: JSON.stringify({ address: HOME }) });
  assert.equal(del.status, 403);
  assert.equal(JSON.parse(del.body).error, "FORBIDDEN");
  assert.equal((await handle({ method: "GET", path: "sessions", headers: bearer })).status, 200, "the token is still a session");
  for (let i = 0; i < 15; i++) await assert.rejects(home.consoleLogin(12345, "peer-c"), code("LOGIN_INPUT_INVALID"));
  await assert.rejects(home.consoleLogin("well-formed-but-unknown", "peer-c"), code("LOGIN_CODE_INVALID"), "malformed tries were never counted");
});

// selfhosted-form 1.0.3: a device that signed in by itself is in no phone's list; this list carries its pass id, so the owner's phone stops it.
test("home 1.0.3: sessions carry the pass id of an account session; the owner's phone stops that one login; it ends at its next check", async () => {
  const { p } = await bound();
  const self = await phone(OWNER, false); // a device of the owner that signed in by itself: no phone approved it
  const entered = await home.prove(await proofInput(self.pass), "peer-a");
  await home.consoleLogin((await home.consoleIssue()).code, "peer-a");
  const list = await home.sessions();
  const own = list.find((s) => s.id === entered.sessionId)!;
  assert.equal(own.passId, (await lb.check(self.pass)).pid, "the login this session hangs on");
  const consoles = list.filter((s) => s.kind === "console");
  assert.equal(consoles.length, 1);
  assert.equal("passId" in consoles[0]!, false, "a console session has none");
  const stranger = await phone("stranger-" + OWNER);
  await assert.rejects(lb.refuse(stranger.pass, own.passId!), (e: { code?: string }) => e.code === "bad_request", "another account's id is refused");
  await lb.refuse(p.pass, own.passId!);
  clock += 11 * 60_000;
  const { events } = await home.sweep({ used: [entered.sessionId] });
  assert.ok(events.some((e) => e.type === "session.ended" && e.sessionId === entered.sessionId), JSON.stringify(events));
  assert.equal((await home.sessions()).some((s) => s.id === entered.sessionId), false);
});

test("home 1.0.3: a state saved before 0.18.5 whose account session has no pid lists it without a pass id", async () => {
  await bound();
  for (const s of store.doc!.sessions) delete s.pid;
  home = createHomePart({ operator: "https://op.example/auth/v1", store, fetch: opFetch, now });
  const list = await home.sessions();
  assert.equal(list.length, 1);
  assert.equal(list[0]!.passId, undefined);
});

// ---- 1.34 (Airi's audit of 0.19.1): N04 and the home part's notes ----
test("1.34 N04: a proof in flight while resetOwner saves writes no session for the former owner", async () => {
  const { p } = await bound();
  let release: () => void = () => {};
  const held = new Promise<void>((r) => { release = r; });
  const save = store.save.bind(store);
  let holdNext = true;
  store.save = async (s: HomeState) => { if (holdNext) { holdNext = false; await held; } return save(s); };
  const reset = home.resetOwner();
  const late = home.prove(await proofInput(p.pass), "peer-a").then(() => "session", (e: unknown) => e instanceof HomeError ? e.code : String(e));
  await new Promise((r) => setTimeout(r, 50)); // the proof has passed its owner check against the cached state
  release();
  await reset;
  assert.equal(await late, "NOT_OWNER_ACCOUNT");
  assert.deepEqual((await home.sessions()).length, 0, "no session on the unbound server");
  assert.equal((await home.status()).bound, false);
});

test("1.34 note: resetOwner also ends the setup code and the console codes that are out", async () => {
  const { p } = await bound();
  const { code: setup } = await home.setupCode();
  const { code: consoleCode } = await home.consoleIssue();
  await home.resetOwner();
  await assert.rejects(home.prove(await proofInput(p.pass, { setupCode: setup }), "peer-a"), code("LOGIN_CODE_INVALID"), "the setup code shown before the reset");
  await assert.rejects(home.consoleLogin(consoleCode, "peer-a"), code("LOGIN_CODE_INVALID"), "a console code issued before the reset");
  const { code: fresh } = await home.setupCode();
  assert.ok((await home.prove(await proofInput(p.pass, { setupCode: fresh }), "peer-a")).token, "a new setup code binds again");
});

test("1.34 note: the guard answers cannot judge, never none, while the part has no state loaded (before the first call, after a failed save)", async () => {
  const fresh = createHomePart({ operator: "https://op.example/auth/v1", store: new MemStore(), fetch: opFetch, now });
  assert.deepEqual(await guard(fresh.publishedSet(), { authorization: "Bearer anything" }), { cannotJudge: true }, "before the first call");
  const { r } = await bound();
  assert.ok("sessionId" in (await guard(home.publishedSet(), { authorization: "Bearer " + r.token })));
  store.failing = true;
  await assert.rejects(home.addAddress("https://other.example:8443"));
  assert.deepEqual(await guard(home.publishedSet(), { authorization: "Bearer " + r.token }), { cannotJudge: true }, "after a failed save");
  assert.deepEqual(await guard({ v: 1, hashes: null } as never, { authorization: "Bearer x" }), { cannotJudge: true }, "a set with no hashes");
});

test("1.34 N04 (SEC-100): a console session's binding proof in flight while resetOwner saves binds nothing; the server stays open only to a new setup code", async () => {
  const { code: c } = await home.consoleIssue();
  await home.consoleLogin(c, "host");
  await home.addAddress(HOME);
  const p = await phone(OWNER);
  let release: () => void = () => {};
  const held = new Promise<void>((r) => { release = r; });
  const save = store.save.bind(store);
  let holdNext = true;
  store.save = async (s: HomeState) => { if (holdNext) { holdNext = false; await held; } return save(s); };
  const reset = home.resetOwner();
  const late = home.prove(await proofInput(p.pass), "host", true).then(() => "bound", (e: unknown) => e instanceof HomeError ? e.code : String(e));
  await new Promise((r) => setTimeout(r, 50)); // the proof has read the console-owned state and passed its checks
  release();
  await reset;
  assert.equal(await late, "NOT_OWNER_ACCOUNT");
  assert.deepEqual(await home.status(), { capability: "login-billing-home/1", bound: false, enforced: true });
  assert.equal((await home.sessions()).length, 0);
});
