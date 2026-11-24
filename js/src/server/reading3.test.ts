// Contract 1.20 ("every device signs in"): the section 6 tests of the server part.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { PassCodec } from "./pass.js";
import { createLoginBilling, createHandler, MemoryStorage, StorageFull, DEFAULT_BUDGETS, LoginBillingError, type LoginBillingConfig, type Storage } from "./index.js";
import { SUB, EMAIL } from "../testing/fixtures.js";
import { createTestKit } from "../testing/index.js";

const KKEY = new Uint8Array(32).fill(7);
const PASSKEY = new Uint8Array(32).fill(9);
const BUNDLE = "dev.example.app";
const GCLIENT = "123-web.apps.googleusercontent.com";

let clock = Date.parse("2026-11-20T00:00:00Z");
const now = () => clock;
const nowS = () => Math.floor(clock / 1000);
const kit = await createTestKit({ now });

let storage: MemoryStorage;
beforeEach(() => { storage = new MemoryStorage(now); clock = Date.parse("2026-11-20T00:00:00Z"); kit.reset(); });

function make(extra: Partial<LoginBillingConfig> = {}) {
  return createLoginBilling({
    signIn: { apple: [BUNDLE], google: [GCLIENT] },
    stores: { apple: kit.appleStore(BUNDLE), google: kit.googleStore("dev.example.app") },
    products: [{ productId: "monthly", store: "apple", kind: "subscription" }],
    kKey: KKEY,
    passKeys: { current: { id: "k1", key: PASSKEY } },
    storage,
    fetch: kit.fetch,
    now,
    ...extra,
  });
}
type LB = ReturnType<typeof make>;

const deriveKFor = (provider: "apple" | "google", sub: string) => make().deriveK(provider, sub);
const code = (c: string) => (e: unknown) => e instanceof LoginBillingError && e.code === c;
const sha = async (s: string) => Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))).toString("hex");
const appleToken = (claims: Record<string, unknown> = {}) => kit.signIdToken({ iss: "https://appleid.apple.com", aud: BUNDLE, sub: SUB, exp: nowS() + 600, iat: nowS(), email: EMAIL, ...claims });

/** A paid iPhone: Apple sign-in with a live monthly subscription. */
async function paidPhone(lb: LB, sub = SUB) {
  const tx = sub === SUB ? "1001" : "2001";
  kit.apple.transactions[tx] = { transactionId: tx, originalTransactionId: tx, productId: "monthly", bundleId: BUNDLE, appAccountToken: await lb.deriveK("apple", sub), type: "Auto-Renewable Subscription", expiresDate: clock + 30 * 86_400_000 };
  kit.apple.status[tx] = 1;
  const { nonce } = await lb.signInNonce();
  return lb.signIn({ provider: "apple", idToken: await appleToken({ nonce: await sha(nonce), sub }), nonce, receipts: [{ store: "apple", transactionId: tx }] });
}

/** Two requests at once; returns how many passed. */
async function race<T>(a: () => Promise<T>, b: () => Promise<T>) {
  const r = await Promise.allSettled([a(), b()]);
  return r.filter((x) => x.status === "fulfilled").length;
}

test("1.20 one use: of two parallel sign-ins with one nonce exactly one passes (0.7.2 finding: get then delete let both through)", async () => {
  const lb = make();
  const { nonce } = await lb.signInNonce();
  const idToken = await appleToken({ nonce: await sha(nonce) });
  assert.equal(await race(() => lb.signIn({ provider: "apple", idToken, nonce }), () => lb.signIn({ provider: "apple", idToken, nonce })), 1);
});

test("1.20 one use: of two parallel takes of a ready slot exactly one gets the pass", async () => {
  const lb = make();
  const phone = await paidPhone(lb);
  const s = await lb.handoffStart({ deviceLabel: "PC" });
  await lb.handoffApprove(phone.pass, { slotId: s.slotId });
  await lb.handoffConfirm(phone.pass, { slotId: s.slotId });
  const take = () => lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }).then((r) => { if (!("pass" in r) || !r.pass) throw new Error("no pass"); return r; });
  assert.equal(await race(take, take), 1);
});

// ---- Web sign-in (1.20 section 2; design-reading3.md 2.2-2.3) ----
const ORIGIN = "https://app.example";
const LOOPBACK = "http://127.0.0.1:53111/Qm9vdHN0cmFwUmV0dXJuUGF0aA";
const LINK = "https://app.example/lb/return";
const webConfig = (returns: Record<string, unknown> = {}) => ({ webSignIn: { publicOrigin: ORIGIN, ...kit.webClients(), returns: { loopback: true, links: [LINK], sessionSchemes: ["dev.example.app"], ...returns } } });
const SECRET = "device-secret-0123456789abcdef";

type Started = { loginId: string; providerUrl: string };
/** start -> the person at the provider -> the provider's redirect to the callback; answers the callback's location (or page). */
async function webUpTo(lb: LB, provider: "apple" | "google", o: { sub?: string; ret?: string; stopOthers?: boolean; heldK?: string; cancel?: boolean } = {}) {
  const started = (await lb.webSignInStart({ provider, return: o.ret ?? LOOPBACK, secretHash: await sha(SECRET), ...(o.stopOthers ? { stopOthers: true } : {}), ...(o.heldK ? { heldK: o.heldK } : {}) }, "/auth/v1/websignin/callback")) as Started;
  const back = new URL(await kit.signInAtProvider(started.providerUrl, { sub: o.sub ?? SUB, cancel: o.cancel }));
  const q = { code: back.searchParams.get("code") ?? undefined, state: back.searchParams.get("state") ?? undefined, error: back.searchParams.get("error") ?? undefined };
  return { started, q, cb: await lb.webSignInCallback(q) };
}
const resultOf = (cb: { location: string } | { page: true }) => ("location" in cb ? new URL(cb.location).searchParams.get("result") : null);

test("1.20 web sign-in: Google and Apple end in a signed pass for the same K as native; the web clients are audiences without being listed", async () => {
  const lb = make(webConfig());
  for (const provider of ["google", "apple"] as const) {
    const { started, cb } = await webUpTo(lb, provider);
    assert.ok("location" in cb && cb.location.startsWith(LOOPBACK + "?result="), "redirected to the stored return with a result only");
    const r = await lb.webSignInTake({ loginId: started.loginId, secret: SECRET, resultCode: resultOf(cb) });
    assert.equal(r.k, await lb.deriveK(provider, SUB));
    assert.deepEqual(r.entitlements, []);
    const c = await lb.check(r.pass);
    assert.equal(c.kind, "signed");
  }
  const g = new URL(((await lb.webSignInStart({ provider: "google", return: LOOPBACK, secretHash: await sha(SECRET) }, "/auth/v1/websignin/callback")) as Started).providerUrl);
  assert.equal(g.searchParams.get("scope"), "openid");
  assert.equal(g.searchParams.get("code_challenge_method"), "S256");
  assert.equal(g.searchParams.get("redirect_uri"), ORIGIN + "/auth/v1/websignin/callback");
  const a = new URL(((await lb.webSignInStart({ provider: "apple", return: LOOPBACK, secretHash: await sha(SECRET) }, "/auth/v1/websignin/callback")) as Started).providerUrl);
  assert.equal(a.searchParams.get("response_mode"), "query");
  assert.equal(a.searchParams.get("scope"), null);
});

test("1.20 web sign-in: a wrong secret, a wrong result code, a used or an expired one is login_gone, and each attempt spends the record", async () => {
  const lb = make(webConfig());
  let w = await webUpTo(lb, "google");
  await assert.rejects(lb.webSignInTake({ loginId: w.started.loginId, secret: "not-the-secret", resultCode: resultOf(w.cb) }), code("login_gone"));
  await assert.rejects(lb.webSignInTake({ loginId: w.started.loginId, secret: SECRET, resultCode: resultOf(w.cb) }), code("login_gone"), "spent by the wrong try");
  w = await webUpTo(lb, "google");
  await assert.rejects(lb.webSignInTake({ loginId: w.started.loginId, secret: SECRET, resultCode: "AAAAAAAAAAAAAAAAAAAAAA" }), code("login_gone"));
  w = await webUpTo(lb, "google");
  await lb.webSignInTake({ loginId: w.started.loginId, secret: SECRET, resultCode: resultOf(w.cb) });
  await assert.rejects(lb.webSignInTake({ loginId: w.started.loginId, secret: SECRET, resultCode: resultOf(w.cb) }), code("login_gone"), "used");
  w = await webUpTo(lb, "google");
  clock += 61_000;
  await assert.rejects(lb.webSignInTake({ loginId: w.started.loginId, secret: SECRET, resultCode: resultOf(w.cb) }), code("login_gone"), "expired after 60 s");
  // A result code made for one record fits no other.
  const one = await webUpTo(lb, "google");
  const two = await webUpTo(lb, "google");
  await assert.rejects(lb.webSignInTake({ loginId: two.started.loginId, secret: SECRET, resultCode: resultOf(one.cb) }), code("login_gone"));
});

test("1.20 web sign-in: every return form outside the product's configuration is return_refused", async () => {
  const lb = make(webConfig());
  const refused = [
    "http://localhost:53111/Qm9vdHN0cmFwUmV0dXJuUGF0aA", "http://127.0.0.1/Qm9vdHN0cmFwUmV0dXJuUGF0aA", "http://127.0.0.1:53111/short",
    "http://u:p@127.0.0.1:53111/Qm9vdHN0cmFwUmV0dXJuUGF0aA", "http://127.0.0.1:53111/Qm9vdHN0cmFwUmV0dXJuUGF0aA?x=1", "http://127.0.0.1:53111/Qm9vdHN0cmFwUmV0dXJuUGF0aA#f",
    "http://127.0.0.1:53111/Qm9vdHN0cmFwUmV0dXJuUGF0aA/more", "https://127.0.0.1:53111/Qm9vdHN0cmFwUmV0dXJuUGF0aA", "http://127.0.0.2:53111/Qm9vdHN0cmFwUmV0dXJuUGF0aA",
    "http://[::1]:53111/Qm9vdHN0cmFwUmV0dXJuUGF0aA", "http://127.1:53111/Qm9vdHN0cmFwUmV0dXJuUGF0aA", "HTTP://127.0.0.1:53111/Qm9vdHN0cmFwUmV0dXJuUGF0aA",
    "https://app.example/lb/return/more", "https://evil.example/lb/return", "http://app.example/lb/return", "javascript:alert(1)", "other.scheme:/x", "dev.example.app.evil:/x", "", 42,
  ];
  for (const ret of refused) {
    await assert.rejects(lb.webSignInStart({ provider: "google", return: ret, secretHash: await sha(SECRET) }, "/cb"), code("return_refused"), String(ret));
  }
  for (const ret of [LOOPBACK, LINK, "dev.example.app:/lb"]) assert.ok(await lb.webSignInStart({ provider: "google", return: ret, secretHash: await sha(SECRET) }, "/cb"));
  const noLoopback = make(webConfig({ loopback: false }));
  await assert.rejects(noLoopback.webSignInStart({ provider: "google", return: LOOPBACK, secretHash: await sha(SECRET) }, "/cb"), code("return_refused"));
  const noWeb = make();
  await assert.rejects(noWeb.webSignInStart({ provider: "google", return: LOOPBACK, secretHash: await sha(SECRET) }, "/cb"), code("provider_unknown"));
});

test("1.20 web sign-in: heldK of another account is account_mismatch with nothing written; stopOthers is written at take", async () => {
  const lb = make(webConfig());
  const phone = await paidPhone(lb, "other-person");
  const otherK = await lb.deriveK("apple", "other-person");
  // The person signs in with SUB while the device holds otherK and asks to stop the others: refused, and otherK's phone lives on.
  const w = await webUpTo(lb, "apple", { stopOthers: true, heldK: otherK });
  await assert.rejects(lb.webSignInTake({ loginId: w.started.loginId, secret: SECRET, resultCode: resultOf(w.cb) }), code("account_mismatch"));
  assert.ok(await lb.check(phone.pass), "nothing was written");
  // The right account: every older pass of it is refused in the take, the new one lives.
  clock += 1000;
  const right = await webUpTo(lb, "apple", { sub: "other-person", stopOthers: true, heldK: otherK });
  const r = await lb.webSignInTake({ loginId: right.started.loginId, secret: SECRET, resultCode: resultOf(right.cb) });
  await assert.rejects(lb.check(phone.pass), code("pass_refused"));
  assert.equal((await lb.check(r.pass)).kind, "signed");
});

test("1.20 web sign-in callback: cancel and failure redirect with an error and spend the record; an unknown or used state is a plain page", async () => {
  const lb = make(webConfig());
  const c = await webUpTo(lb, "apple", { cancel: true });
  assert.ok("location" in c.cb && new URL(c.cb.location).searchParams.get("error") === "signin_cancelled" && !new URL(c.cb.location).searchParams.get("result"));
  assert.deepEqual(await lb.webSignInCallback(c.q), { page: true }, "the state was used");
  const started = (await lb.webSignInStart({ provider: "google", return: LOOPBACK, secretHash: await sha(SECRET) }, "/cb")) as Started;
  const state = new URL(started.providerUrl).searchParams.get("state")!;
  const failed = await lb.webSignInCallback({ code: "not-a-code", state });
  assert.ok("location" in failed && new URL(failed.location).searchParams.get("error") === "signin_failed");
  assert.deepEqual(await lb.webSignInCallback({ code: "x", state: "AAAAAAAAAAAAAAAAAAAAAA" }), { page: true });
  assert.deepEqual(await lb.webSignInCallback({ code: "x" }), { page: true });
});

test("1.20 one use: of two parallel callbacks of one state, and of two parallel takes of one result, exactly one passes", async () => {
  const lb = make(webConfig());
  const started = (await lb.webSignInStart({ provider: "google", return: LOOPBACK, secretHash: await sha(SECRET) }, "/cb")) as Started;
  const back = new URL(await kit.signInAtProvider(started.providerUrl, { sub: SUB }));
  const q = { code: back.searchParams.get("code")!, state: back.searchParams.get("state")! };
  const cb = () => lb.webSignInCallback(q).then((r) => { if (!("location" in r)) throw new Error("page"); return r; });
  const both = await Promise.allSettled([cb(), cb()]);
  assert.equal(both.filter((x) => x.status === "fulfilled").length, 1);
  const loc = (both.find((x) => x.status === "fulfilled") as PromiseFulfilledResult<{ location: string }>).value.location;
  const take = () => lb.webSignInTake({ loginId: started.loginId, secret: SECRET, resultCode: new URL(loc).searchParams.get("result") });
  assert.equal(await race(take, take), 1);
});

test("1.20 handler: GET websignin/callback answers a 302 with no-referrer and no-store, or a plain 400 page; start names the operator's callback", async () => {
  const lb = make(webConfig());
  const h = createHandler(lb, { prefix: "/auth/v1" });
  const res = await h.handle(new Request(ORIGIN + "/auth/v1/websignin/start", { method: "POST", body: JSON.stringify({ provider: "google", return: LOOPBACK, secretHash: await sha(SECRET) }) }));
  const started = (await res!.json()) as Started;
  assert.equal(new URL(started.providerUrl).searchParams.get("redirect_uri"), ORIGIN + "/auth/v1/websignin/callback");
  const back = new URL(await kit.signInAtProvider(started.providerUrl, { sub: SUB }));
  const cb = await h.handle(new Request(ORIGIN + "/auth/v1/websignin/callback" + back.search));
  assert.equal(cb!.status, 302);
  assert.equal(cb!.headers.get("referrer-policy"), "no-referrer");
  assert.equal(cb!.headers.get("cache-control"), "no-store");
  assert.ok(cb!.headers.get("location")!.startsWith(LOOPBACK + "?result="));
  const again = await h.handle(new Request(ORIGIN + "/auth/v1/websignin/callback" + back.search));
  assert.equal(again!.status, 400);
  assert.equal(again!.headers.get("location"), null);
  const r = new URL(cb!.headers.get("location")!).searchParams.get("result");
  const taken = await h.handle(new Request(ORIGIN + "/auth/v1/websignin/take", { method: "POST", body: JSON.stringify({ loginId: started.loginId, secret: SECRET, resultCode: r }) }));
  assert.equal(taken!.status, 200);
  const gone = await h.handle(new Request(ORIGIN + "/auth/v1/websignin/take", { method: "POST", body: JSON.stringify({ loginId: started.loginId, secret: SECRET, resultCode: r }) }));
  assert.equal(gone!.status, 410);
});

// ---- The handoff under the account rule (1.20 section 2; design-reading3.md 3) ----
const passes = new PassCodec({ current: { id: "k1", key: PASSKEY } });

/** A signed device: web sign-in of sub with Apple. */
async function signedDevice(lb: LB, sub = SUB) {
  const w = await webUpTo(lb, "apple", { sub });
  return lb.webSignInTake({ loginId: w.started.loginId, secret: SECRET, resultCode: resultOf(w.cb) });
}

test("1.20 handoff: the phone of the same account hands its contract to the signed device's own pass (same pass id and login start)", async () => {
  const lb = make(webConfig());
  const pc = await signedDevice(lb);
  clock += 5000;
  const phone = await paidPhone(lb);
  const s = await lb.handoffStart({ deviceLabel: "PC" }, pc.pass);
  assert.deepEqual(await lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }, pc.pass), { status: "pending" });
  await lb.handoffApprove(phone.pass, { slotId: s.slotId });
  const before = await passes.open(pc.pass);
  const c = await lb.handoffConfirm(phone.pass, { slotId: s.slotId });
  assert.equal(c.issuedPassId, before.pid, "no new pass id: the starter's own");
  const t = (await lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }, pc.pass)) as { pass: string };
  const after = await passes.open(t.pass);
  assert.deepEqual([after.kind, after.pid, after.iat, after.k], ["signed", before.pid, before.iat, before.k]);
  assert.deepEqual((await lb.check(t.pass)).entitlements.map((e) => e.productId), ["monthly"]);
  await assert.rejects(lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }, pc.pass), code("slot_gone"), "one pickup");
});

test("1.20 handoff: approve and confirm refuse another account with nothing written", async () => {
  const lb = make(webConfig());
  const pc = await signedDevice(lb);
  const mine = await paidPhone(lb);
  const theirs = await paidPhone(lb, "someone-else");
  const s = await lb.handoffStart({ deviceLabel: "PC" }, pc.pass);
  await assert.rejects(lb.handoffApprove(theirs.pass, { slotId: s.slotId }), code("account_mismatch"));
  await assert.rejects(lb.handoffApprove(theirs.pass, { shortCode: s.shortCode }), code("account_mismatch"));
  // Nothing was written: the right phone still finds the slot open.
  await lb.handoffApprove(mine.pass, { slotId: s.slotId });
  await assert.rejects(lb.handoffConfirm(theirs.pass, { slotId: s.slotId }), code("account_mismatch"));
  assert.ok(await lb.handoffConfirm(mine.pass, { slotId: s.slotId }));
});

test("1.20 handoff: a starter already entitled (exempt) gets not_needed, an outcome; the slot stays as it was", async () => {
  const K = await deriveKFor("apple", SUB);
  const lb = make({ ...webConfig(), exemptK: [K] });
  const pc = await signedDevice(lb);
  const phone = await paidPhone(lb);
  const s = await lb.handoffStart({ deviceLabel: "PC" }, pc.pass);
  assert.deepEqual(await lb.handoffApprove(phone.pass, { slotId: s.slotId }), { outcome: "not_needed" });
  await assert.rejects(lb.handoffConfirm(phone.pass, { slotId: s.slotId }), code("slot_gone"), "never seen, so nothing to confirm");
});

test("1.20 handoff: who may start and take; oldHandoff off refuses the old flow", async () => {
  const lb = make(webConfig());
  const pc = await signedDevice(lb);
  const phone = await paidPhone(lb);
  await assert.rejects(lb.handoffStart({ deviceLabel: "x" }, phone.pass), code("bad_request"), "a store device has its own contract");
  // An old handoff pass never proved its account.
  const old = await lb.handoffStart({ deviceLabel: "old" });
  await lb.handoffApprove(phone.pass, { slotId: old.slotId });
  await lb.handoffConfirm(phone.pass, { slotId: old.slotId });
  const handoffPass = ((await lb.handoffTake({ slotId: old.slotId, takeSecret: old.takeSecret })) as { pass: string }).pass;
  await assert.rejects(lb.handoffStart({ deviceLabel: "x" }, handoffPass), code("not_store_device"));
  // Only the starter's own pass takes its slot.
  const s = await lb.handoffStart({ deviceLabel: "PC" }, pc.pass);
  await assert.rejects(lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }), code("pass_invalid"));
  const pc2 = await signedDevice(lb);
  await assert.rejects(lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }, pc2.pass), code("slot_gone"), "another login of the same account");
  // oldHandoff off: no anonymous start, and an old slot left from before cannot be approved.
  const left = await lb.handoffStart({ deviceLabel: "left" });
  const off = make({ ...webConfig(), oldHandoff: "off" });
  await assert.rejects(off.handoffStart({ deviceLabel: "x" }), code("pass_invalid"));
  await assert.rejects(off.handoffApprove(phone.pass, { slotId: left.slotId }), code("slot_gone"));
  assert.ok(await off.handoffStart({ deviceLabel: "PC" }, pc.pass));
});

test("1.20 one use: of two parallel takes of a ready 1.20 slot exactly one gets the re-issued pass", async () => {
  const lb = make(webConfig());
  const pc = await signedDevice(lb);
  const phone = await paidPhone(lb);
  const s = await lb.handoffStart({ deviceLabel: "PC" }, pc.pass);
  await lb.handoffApprove(phone.pass, { slotId: s.slotId });
  await lb.handoffConfirm(phone.pass, { slotId: s.slotId });
  const take = () => lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }, pc.pass).then((r) => { if (!("pass" in r)) throw new Error("no pass"); return r; });
  assert.equal(await race(take, take), 1);
});

test("1.20 handler: handoff/start and handoff/take carry the signed device's Bearer pass", async () => {
  const lb = make(webConfig());
  const h = createHandler(lb, { prefix: "/auth/v1" });
  const pc = await signedDevice(lb);
  const phone = await paidPhone(lb);
  const post = (path: string, body: unknown, pass?: string) => h.handle(new Request(ORIGIN + "/auth/v1/" + path, { method: "POST", body: JSON.stringify(body), headers: pass ? { authorization: "Bearer " + pass } : {} }));
  const s = (await (await post("handoff/start", { deviceLabel: "PC" }, pc.pass))!.json()) as { slotId: string; takeSecret: string };
  await post("handoff/approve", { slotId: s.slotId }, phone.pass);
  await post("handoff/confirm", { slotId: s.slotId }, phone.pass);
  const t = (await (await post("handoff/take", { slotId: s.slotId, takeSecret: s.takeSecret, carrier: "bearer" }, pc.pass))!.json()) as { status: string; pass: string };
  assert.equal(t.status, "ready");
  assert.equal((await lb.check(t.pass)).kind, "signed");
});

// ---- Proof to a user's own server, and the ticket (1.20 section 2; design-reading3.md 4.2, 4.6) ----
const AUD = "https://home.example:8443";
const NONCE = "server-nonce-12345";

test("1.20 proof: one use; a wrong audience or nonce spends the code; it expires after 60 s; a handoff pass may not prove", async () => {
  const lb = make(webConfig());
  const pc = await signedDevice(lb);
  const phone = await paidPhone(lb);
  const { code: c1 } = await lb.proveStart(phone.pass, { audience: AUD, nonce: NONCE });
  const r = await lb.proveTake({ code: c1, audience: AUD, nonce: NONCE });
  assert.equal(r.k, phone.k);
  assert.equal(r.passId, (await lb.check(phone.pass)).passId);
  assert.deepEqual(r.entitlements.map((e) => e.productId), ["monthly"]);
  await assert.rejects(lb.proveTake({ code: c1, audience: AUD, nonce: NONCE }), code("proof_gone"), "one use");
  const { code: c2 } = await lb.proveStart(pc.pass, { audience: AUD, nonce: NONCE });
  await assert.rejects(lb.proveTake({ code: c2, audience: "https://lure.example", nonce: NONCE }), code("proof_gone"));
  await assert.rejects(lb.proveTake({ code: c2, audience: AUD, nonce: NONCE }), code("proof_gone"), "the wrong audience spent it");
  const { code: c3 } = await lb.proveStart(pc.pass, { audience: AUD, nonce: NONCE });
  await assert.rejects(lb.proveTake({ code: c3, audience: AUD, nonce: "another-nonce" }), code("proof_gone"));
  await assert.rejects(lb.proveTake({ code: c3, audience: AUD, nonce: NONCE }), code("proof_gone"), "the wrong nonce spent it");
  const { code: c4 } = await lb.proveStart(pc.pass, { audience: AUD, nonce: NONCE });
  clock += 61_000;
  await assert.rejects(lb.proveTake({ code: c4, audience: AUD, nonce: NONCE }), code("proof_gone"), "expired");
  for (const audience of ["https://home.example:8443/", "https://Home.example:8443", "https://home.example:443", "ftp://home.example", "home.example", undefined]) {
    await assert.rejects(lb.proveStart(phone.pass, { audience, nonce: NONCE }), code("bad_request"), String(audience));
  }
  await assert.rejects(lb.proveStart(phone.pass, { audience: AUD, nonce: "short" }), code("bad_request"));
  await assert.rejects(lb.proveStart(phone.pass, { audience: AUD, nonce: NONCE, ticketFor: "x".repeat(65) }), code("bad_request"));
  const old = await lb.handoffStart({ deviceLabel: "old" });
  await lb.handoffApprove(phone.pass, { slotId: old.slotId });
  await lb.handoffConfirm(phone.pass, { slotId: old.slotId });
  const handoffPass = ((await lb.handoffTake({ slotId: old.slotId, takeSecret: old.takeSecret })) as { pass: string }).pass;
  await assert.rejects(lb.proveStart(handoffPass, { audience: AUD, nonce: NONCE }), code("not_store_device"));
});

test("1.20 one use: of two parallel takes of one proof code exactly one passes", async () => {
  const lb = make(webConfig());
  const phone = await paidPhone(lb);
  const { code: c } = await lb.proveStart(phone.pass, { audience: AUD, nonce: NONCE });
  const take = () => lb.proveTake({ code: c, audience: AUD, nonce: NONCE });
  assert.equal(await race(take, take), 1);
});

test("1.20 ticket: answered with the proof, never a pass nor a pass a ticket; ended by refuse, by notBefore and after ticketDays", async () => {
  const lb = make(webConfig());
  const phone = await paidPhone(lb);
  const ticketOf = async (pass: string) => {
    const { code: c } = await lb.proveStart(pass, { audience: AUD, nonce: NONCE, ticketFor: "push-hash" });
    return (await lb.proveTake({ code: c, audience: AUD, nonce: NONCE })).ticket!;
  };
  const t = await ticketOf(phone.pass);
  assert.deepEqual(await lb.ticketCheck({ ticket: t }), { entitlements: (await lb.check(phone.pass)).entitlements, value: "push-hash" });
  await assert.rejects(lb.check(t), code("pass_invalid"), "a ticket is never a pass");
  await assert.rejects(lb.handoffStart({ deviceLabel: "x" }, t), code("pass_invalid"));
  await assert.rejects(lb.ticketCheck({ ticket: phone.pass }), code("ticket_invalid"), "a pass is never a ticket");
  await assert.rejects(lb.ticketCheck({ ticket: 7 }), code("ticket_invalid"));
  // Ended with its login: a stop of that pass id.
  const pc = await signedDevice(lb);
  const tpc = await ticketOf(pc.pass);
  await lb.refuse(phone.pass, (await lb.check(pc.pass)).passId);
  await assert.rejects(lb.ticketCheck({ ticket: tpc }), code("ticket_ended"));
  // Ended by stop-all-others (notBefore after its login start).
  clock += 1000;
  const { nonce } = await lb.signInNonce();
  await lb.signIn({ provider: "apple", idToken: await appleToken({ nonce: await sha(nonce) }), nonce, stopOthers: true });
  await assert.rejects(lb.ticketCheck({ ticket: t }), code("ticket_ended"));
  // After ticketDays.
  const fresh = await signedDevice(lb);
  const tf = await ticketOf(fresh.pass);
  assert.ok(await lb.ticketCheck({ ticket: tf }));
  clock += 14 * 86_400_000 + 1;
  await assert.rejects(lb.ticketCheck({ ticket: tf }), code("ticket_ended"));
});

test("1.20 handler: prove/start with the pass, prove/take and ticket/check anonymous", async () => {
  const lb = make(webConfig());
  const h = createHandler(lb, { prefix: "/auth/v1" });
  const phone = await paidPhone(lb);
  const post = (path: string, body: unknown, pass?: string) => h.handle(new Request(ORIGIN + "/auth/v1/" + path, { method: "POST", body: JSON.stringify(body), headers: pass ? { authorization: "Bearer " + pass } : {} }));
  const { code: c } = (await (await post("prove/start", { audience: AUD, nonce: NONCE, ticketFor: "v" }, phone.pass))!.json()) as { code: string };
  const r = (await (await post("prove/take", { code: c, audience: AUD, nonce: NONCE }))!.json()) as { ticket: string; k: string };
  assert.equal(r.k, phone.k);
  const tc = await post("ticket/check", { ticket: r.ticket });
  assert.equal(tc!.status, 200);
  assert.equal((await post("prove/take", { code: c, audience: AUD, nonce: NONCE }))!.status, 410);
  assert.equal((await post("ticket/check", { ticket: phone.pass }))!.status, 401);
});

test("1.20 never-log: a provider's unasked e-mail and name, and the subject, appear in no redirect, answer or console line of the web way", async () => {
  const lb = make(webConfig());
  const h = createHandler(lb, { prefix: "/auth/v1" });
  const seen: string[] = [];
  const saved = { ...console };
  for (const m of ["log", "info", "warn", "error", "debug", "trace"] as const) console[m] = (...a: unknown[]) => { seen.push(a.map(String).join(" ")); };
  try {
    const out: string[] = [];
    const res = await h.handle(new Request(ORIGIN + "/auth/v1/websignin/start", { method: "POST", body: JSON.stringify({ provider: "google", return: LOOPBACK, secretHash: await sha(SECRET) }) }));
    const started = (await res!.json()) as Started;
    const back = new URL(await kit.signInAtProvider(started.providerUrl, { sub: SUB, claims: { email: EMAIL, name: "Taro Example", email_verified: true } }));
    const cb = await h.handle(new Request(ORIGIN + "/auth/v1/websignin/callback" + back.search));
    out.push(cb!.headers.get("location")!, await cb!.text());
    const r = new URL(cb!.headers.get("location")!).searchParams.get("result");
    const taken = await h.handle(new Request(ORIGIN + "/auth/v1/websignin/take", { method: "POST", body: JSON.stringify({ loginId: started.loginId, secret: SECRET, resultCode: r }) }));
    out.push(await taken!.text());
    const all = out.join("\n") + seen.join("\n");
    for (const secret of [SUB, EMAIL, "Taro Example"]) assert.ok(!all.includes(secret), secret);
    assert.deepEqual(seen, []);
  } finally {
    Object.assign(console, saved);
  }
});

test("1.20 (0.10.1): POST check answers the public face; websignin/take refuses the replaced pass in the same step", async () => {
  const lb = make(webConfig());
  const h = createHandler(lb, { prefix: "/auth/v1" });
  const phone = await paidPhone(lb);
  const res = await h.handle(new Request(ORIGIN + "/auth/v1/check", { method: "POST", body: "{}", headers: { authorization: "Bearer " + phone.pass } }));
  const body = (await res!.json()) as Record<string, unknown>;
  assert.deepEqual(Object.keys(body).sort(), ["entitlements", "k", "kind", "passId"]);
  assert.equal(body.kind, "store");
  assert.equal((await h.handle(new Request(ORIGIN + "/auth/v1/check", { method: "POST", body: "{}" })))!.status, 401);
  // A web sign-in over a kept pass: that pass dies with the take.
  const first = await signedDevice(lb);
  const w = await webUpTo(lb, "apple");
  await lb.webSignInTake({ loginId: w.started.loginId, secret: SECRET, resultCode: resultOf(w.cb), replaces: first.pass });
  await assert.rejects(lb.check(first.pass), code("pass_refused"));
  // The presented pass is refused whatever its account, as in signIn (Mint's correction): the device signs in with another account.
  const other = await signedDevice(lb, "someone-else");
  const w3 = await webUpTo(lb, "apple");
  await lb.webSignInTake({ loginId: w3.started.loginId, secret: SECRET, resultCode: resultOf(w3.cb), replaces: other.pass });
  await assert.rejects(lb.check(other.pass), code("pass_refused"));
  // A replaces that cannot be read never fails the take.
  const w2 = await webUpTo(lb, "apple");
  assert.ok(await lb.webSignInTake({ loginId: w2.started.loginId, secret: SECRET, resultCode: resultOf(w2.cb), replaces: "not-a-pass" }));
});

test("1.21 per-caller limit: counted in storage; of 20 parallel hits with limit 5 exactly 5 pass; the window resets", async () => {
  const results = await Promise.all(Array.from({ length: 20 }, () => storage.hit("hit:x", 5, 60_000)));
  assert.equal(results.filter(Boolean).length, 5);
  clock += 60_001;
  assert.equal(await storage.hit("hit:x", 5, 60_000), true);
});

test("1.21 handler: an anonymous limited path answers 429 past the caller's limit; other callers, no address and a signed start are not limited; no address is stored", async () => {
  const lb = make({ ...webConfig(), limits: { "websignin/start": { limit: 3, windowSeconds: 60 } } });
  const h = createHandler(lb, { prefix: "/auth/v1" });
  const start = async (ip?: string) => (await h.handle(new Request(ORIGIN + "/auth/v1/websignin/start", { method: "POST", body: JSON.stringify({ provider: "google", return: LOOPBACK, secretHash: await sha(SECRET) }), headers: ip ? { "cf-connecting-ip": ip } : {} })))!.status;
  const statuses = [];
  for (let i = 0; i < 4; i++) statuses.push(await start("203.0.113.7"));
  assert.deepEqual(statuses, [200, 200, 200, 429]);
  assert.equal(await start("203.0.113.8"), 200);
  assert.equal(await start(), 200);
  const pc = await signedDevice(lb);
  const custom = createHandler(lb, { prefix: "/auth/v1", caller: () => "203.0.113.7" });
  const res = await custom.handle(new Request(ORIGIN + "/auth/v1/handoff/start", { method: "POST", body: JSON.stringify({ deviceLabel: "PC" }), headers: { authorization: "Bearer " + pc.pass } }));
  assert.equal(res!.status, 200, "a signed device's own start is not anonymous");
  const keys = [...(storage as unknown as { items: Map<string, unknown> }).items.keys()];
  assert.ok(keys.some((k) => k.startsWith("hit:")));
  assert.ok(!keys.some((k) => k.includes("203.0.113")), "the address is never written");
});

test("1.21 every call out asks redirect manual and refuses a 3xx (workerd refuses \"error\"; a followed redirect could carry a bearer away)", async () => {
  const seen: (string | undefined)[] = [];
  const spy = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => { seen.push(init?.redirect); return kit.fetch(input, init); }) as typeof fetch;
  const lb = make({ ...webConfig(), fetch: spy });
  await paidPhone(lb); // JWKS and the App Store Server API
  const w = await webUpTo(lb, "google"); // the token exchange and the revoke
  await lb.webSignInTake({ loginId: w.started.loginId, secret: SECRET, resultCode: resultOf(w.cb) });
  assert.ok(seen.length >= 4);
  assert.deepEqual([...new Set(seen)], ["manual"]);
  // A token endpoint that redirects: the exchange is refused, the login ends in signin_failed.
  const redirecting = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) =>
    String(input).includes("oauth2.googleapis.com/token") ? new Response(null, { status: 302, headers: { location: "https://evil.example/" } }) : kit.fetch(input, init)) as typeof fetch;
  const lb2 = make({ ...webConfig(), fetch: redirecting });
  const w2 = await webUpTo(lb2, "google");
  assert.ok("location" in w2.cb && new URL(w2.cb.location).searchParams.get("error") === "signin_failed");
});

test("1.21 web reasons: signin_failed says why from a fixed list, in the redirect and in the one log line; cancel stays signin_cancelled", async () => {
  const lines: string[] = [];
  const lb = make({ ...webConfig(), log: (l) => lines.push(l) });
  const reasonOf = (cb: { location: string } | { page: true }) => ("location" in cb ? [new URL(cb.location).searchParams.get("error"), new URL(cb.location).searchParams.get("reason")] : ["page", null]);
  const start = async () => {
    const s = (await lb.webSignInStart({ provider: "google", return: LOOPBACK, secretHash: await sha(SECRET) }, "/cb")) as Started;
    return { s, state: new URL(s.providerUrl).searchParams.get("state")! };
  };
  // The person cancels: no reason, no line.
  assert.deepEqual(reasonOf((await webUpTo(lb, "google", { cancel: true })).cb), ["signin_cancelled", null]);
  // The provider says no for another reason.
  let st = await start();
  assert.deepEqual(reasonOf(await lb.webSignInCallback({ error: "server_error", state: st.state })), ["signin_failed", "provider_denied"]);
  // The token endpoint refuses the code: its OAuth error code.
  st = await start();
  assert.deepEqual(reasonOf(await lb.webSignInCallback({ code: "not-a-code", state: st.state })), ["signin_failed", "exchange_failed:invalid_grant"]);
  // The id token fails a check: its name.
  for (const [claims, check] of [[{ aud: "someone-else" }, "audience"], [{ nonce: "other" }, "nonce"], [{ iss: "https://evil.example" }, "issuer"]] as const) {
    st = await start();
    const back = new URL(await kit.signInAtProvider(st.s.providerUrl, { sub: SUB, claims }));
    assert.deepEqual(reasonOf(await lb.webSignInCallback({ code: back.searchParams.get("code")!, state: back.searchParams.get("state")! })), ["signin_failed", "token_invalid:" + check]);
  }
  // Anything else (here a token endpoint that redirects): internal.
  const lb2 = make({ ...webConfig(), log: (l) => lines.push(l), fetch: ((input: Parameters<typeof fetch>[0], init?: RequestInit) => String(input).includes("oauth2.googleapis.com/token") ? Promise.resolve(new Response(null, { status: 302, headers: { location: "https://x/" } })) : kit.fetch(input, init)) as typeof fetch });
  assert.deepEqual(reasonOf((await webUpTo(lb2, "google")).cb), ["signin_failed", "internal"]);
  assert.deepEqual(lines, [
    "login-billing websignin signin_failed provider_denied",
    "login-billing websignin signin_failed exchange_failed:invalid_grant",
    "login-billing websignin signin_failed token_invalid:audience",
    "login-billing websignin signin_failed token_invalid:nonce",
    "login-billing websignin signin_failed token_invalid:issuer",
    "login-billing websignin signin_failed internal",
  ]);
});

test("1.22 F1: a handoff/start whose Authorization the route does not read, or whose pass does not open, counts as anonymous and is limited", async () => {
  const lb = make({ ...webConfig(), limits: { "handoff/start": { limit: 2, windowSeconds: 60 } } });
  const h = createHandler(lb, { prefix: "/auth/v1", caller: () => "203.0.113.9" });
  const start = async (authorization: string) => (await h.handle(new Request(ORIGIN + "/auth/v1/handoff/start", { method: "POST", body: JSON.stringify({ deviceLabel: "PC" }), headers: { authorization } })))!.status;
  assert.deepEqual([await start("Basic eDp5"), await start("Token whatever"), await start("Basic eDp5")], [200, 200, 429]);
  assert.equal(await start("Bearer not-a-pass"), 429, "a bearer that does not open is anonymous too");
  const pc = await signedDevice(lb);
  assert.equal(await start("Bearer " + pc.pass), 200, "a signed pass the route opened is not anonymous");
});

test("1.22 F1: a signed start is limited per pass id; another login of the same account is not", async () => {
  const lb = make({ ...webConfig(), limits: { "handoff/start:signed": { limit: 2, windowSeconds: 60 } } });
  const pc = await signedDevice(lb);
  await lb.handoffStart({ deviceLabel: "PC" }, pc.pass);
  await lb.handoffStart({ deviceLabel: "PC" }, pc.pass);
  await assert.rejects(lb.handoffStart({ deviceLabel: "PC" }, pc.pass), code("rate_limited"));
  const other = await signedDevice(lb);
  assert.ok((await lb.handoffStart({ deviceLabel: "PC" }, other.pass)).slotId);
  clock += 60_001;
  assert.ok((await lb.handoffStart({ deviceLabel: "PC" }, pc.pass)).slotId, "the window resets");
});

test("1.22 F1: a full anonymous slot budget leaves a signed start working (separate kinds sslot and scode); the phone still finds it", async () => {
  // The kinds slot and code are full, as a flood of anonymous starts leaves them; sslot and scode are not.
  const full: Storage = new Proxy(storage, { get: (t, k) => k === "put" ? (key: string, v: string, ttl: number) => (/^(slot|code):/.test(key) ? Promise.reject(new StorageFull()) : t.put(key, v, ttl)) : (t as never)[k] });
  const lb = make({ ...webConfig(), storage: full });
  await assert.rejects(lb.handoffStart({ deviceLabel: "anon" }), (e) => e instanceof StorageFull);
  const pc = await signedDevice(lb);
  const s = await lb.handoffStart({ deviceLabel: "PC" }, pc.pass);
  const keys = [...(storage as unknown as { items: Map<string, unknown> }).items.keys()];
  assert.ok(keys.includes("sslot:" + s.slotId) && keys.some((k) => k.startsWith("scode:")));
  const phone = await paidPhone(lb);
  assert.equal(((await lb.handoffApprove(phone.pass, { shortCode: s.shortCode })) as { slotId: string }).slotId, s.slotId, "found by its short code");
  assert.equal(DEFAULT_BUDGETS.sslot, 20_000);
  assert.equal(DEFAULT_BUDGETS.scode, 20_000);
});

// ---- 1.32: endAllLogins, for a product's account deletion (server part only) ----
const keysOf = (s: MemoryStorage) => new Set((s as unknown as { items: Map<string, unknown> }).items.keys());

test("1.32 endAllLogins: from a store, a signed and a handoff pass, every login of K before the call ends, the caller's included; another K lives; a sign-in after lives", async () => {
  for (const from of ["store", "signed", "handoff"] as const) {
    storage = new MemoryStorage(now);
    const lb = make(webConfig());
    const events: unknown[] = [];
    lb.onPassEnded((e) => events.push(e));
    const phone = await paidPhone(lb);
    const phone2 = await paidPhone(lb);
    const pc = await signedDevice(lb);
    const s = await lb.handoffStart({ deviceLabel: "PC" });
    await lb.handoffApprove(phone.pass, { slotId: s.slotId });
    await lb.handoffConfirm(phone.pass, { slotId: s.slotId });
    const handoff = ((await lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret })) as { pass: string }).pass;
    const other = await paidPhone(lb, "other-subject");
    // A renewal and a receipt answer issued before the call.
    clock += 25 * 3_600_000;
    // An open slot confirmed before the call and taken after it, inside the slot's 5 minutes.
    const late = await lb.handoffStart({ deviceLabel: "late" });
    await lb.handoffApprove(phone.pass, { slotId: late.slotId });
    await lb.handoffConfirm(phone.pass, { slotId: late.slotId });
    const renewed = (await lb.check(phone2.pass)).renewedPass!;
    assert.ok(renewed);
    const receiptPass = (await lb.attachReceipt(phone.pass, [{ store: "apple", transactionId: "1001" }])).pass;
    // A ticket for a user's own server, issued before the call.
    const { code: c } = await lb.proveStart(phone.pass, { audience: AUD, nonce: NONCE, ticketFor: "ticket-value" });
    const ticket = (await lb.proveTake({ code: c, audience: AUD, nonce: NONCE })).ticket!;
    assert.ok(ticket);

    const caller = { store: phone.pass, signed: pc.pass, handoff }[from];
    const before = keysOf(storage);
    events.length = 0;
    assert.deepEqual(await lb.endAllLogins(caller), { ok: true }, from + ": ok and no pass");
    const added = [...keysOf(storage)].filter((key) => !before.has(key));
    assert.deepEqual(added, ["notbefore:" + phone.k], from + ": nothing new but the notBefore record");
    assert.deepEqual(events, [{ k: phone.k, all: true }], from + ": onPassEnded once");
    // The slot still gives its pass; it carries the approver's login start, so it is refused at its first use.
    const taken = ((await lb.handoffTake({ slotId: late.slotId, takeSecret: late.takeSecret })) as { pass: string }).pass;
    for (const [name, pass] of [["store", phone.pass], ["second store", phone2.pass], ["signed", pc.pass], ["handoff", handoff], ["renewed", renewed], ["receipt answer", receiptPass], ["taken after the call", taken]] as const) {
      await assert.rejects(lb.check(pass), code("pass_refused"), from + ": " + name);
    }
    await assert.rejects(lb.ticketCheck({ ticket }), code("ticket_ended"), from + ": the ticket");
    assert.equal((await lb.check(other.pass)).k, other.k, from + ": another K still checks");
    clock += 1;
    const again = await paidPhone(lb);
    assert.equal((await lb.check(again.pass)).k, phone.k, from + ": a sign-in after the call gets a working pass");
    // The record's expiry is the pass lifetime.
    clock += 14 * 86_400_000 - 2;
    assert.ok(await storage.get("notbefore:" + phone.k), from + ": kept until the pass lifetime");
    clock += 1;
    assert.equal(await storage.get("notbefore:" + phone.k), undefined, from + ": then gone");
  }
});

test("1.32 endAllLogins: a pass begun in the same millisecond dies too; a notBefore ahead of this clock is never lowered", async () => {
  const lb = make(webConfig());
  const phone = await paidPhone(lb);
  await lb.endAllLogins(phone.pass); // the same clock value as the sign-in
  await assert.rejects(lb.check(phone.pass), code("pass_refused"), "same millisecond");
  await storage.put("notbefore:" + phone.k, String(clock + 60_000), 86_400_000); // a stop on a server whose clock runs ahead
  clock += 1;
  const { nonce } = await lb.signInNonce();
  const ahead = await lb.signIn({ provider: "apple", idToken: await appleToken({ nonce: await sha(nonce) }), nonce, stopOthers: true });
  await lb.endAllLogins(ahead.pass);
  assert.ok(Number(await storage.get("notbefore:" + phone.k)) > clock + 60_000 - 1, "above the earlier value");
  await assert.rejects(lb.check(ahead.pass), code("pass_refused"), "the caller started ahead of this clock and still dies");
});

test("1.32 endAllLogins (0.21.3): another device's sign-in in the same millisecond as the call dies; one 1 ms later stands", async () => {
  const lb = make(webConfig());
  const caller = await paidPhone(lb);
  clock += 10; // the clock stands still from here: the other device's sign-in and the call share one millisecond
  const sameMs = await paidPhone(lb);
  assert.equal((await lb.check(sameMs.pass)).k, caller.k);
  await lb.endAllLogins(caller.pass);
  await assert.rejects(lb.check(sameMs.pass), code("pass_refused"), "a login of K begun in the call's millisecond");
  clock += 1;
  const after = await paidPhone(lb);
  assert.equal((await lb.check(after.pass)).k, caller.k, "a sign-in 1 ms after the call stands");
});

const valuesOf = (s: MemoryStorage) => [...(s as unknown as { items: Map<string, { value: string; until: number }> }).items].map(([k, v]) => k + "=" + v.value + "@" + v.until).sort();

test("1.32 endAllLogins: an invalid, refused or expired pass answers pass_* and writes nothing; no wire route reaches it", async () => {
  const lb = make(webConfig());
  const expired = await paidPhone(lb);
  clock += 15 * 86_400_000;
  const refused = await paidPhone(lb);
  await lb.signOut(refused.pass);
  const live = await paidPhone(lb);
  const events: unknown[] = [];
  lb.onPassEnded((e) => events.push(e));
  const before = valuesOf(storage);
  for (const [c, pass] of [["pass_invalid", "not-a-pass"], ["pass_refused", refused.pass], ["pass_expired", expired.pass]] as const) {
    await assert.rejects(lb.endAllLogins(pass), code(c), c);
  }
  assert.deepEqual(valuesOf(storage), before, "pass_* writes nothing");
  assert.deepEqual(events, [], "and ends nothing");

  // Every route of section 4, POST and GET, with the live pass, and the names it could have had.
  let reached = 0;
  const spy = { ...lb, endAllLogins: async () => { reached++; return { ok: true as const }; } };
  const h = createHandler(spy, { prefix: "/auth/v1", origins: [ORIGIN] });
  const routes = ["websignin/start", "websignin/take", "websignin/callback", "prove/start", "prove/take", "ticket/check", "check", "signin/nonce", "signin", "receipt", "handoff/start", "handoff/approve", "handoff/confirm", "handoff/take", "refuse", "signout", "endalllogins", "endAllLogins", "end-all-logins", "endall", "me", "account"];
  for (const route of routes) for (const method of ["POST", "GET"]) {
    await h.handle(new Request("https://api.example/auth/v1/" + route, { method, headers: { authorization: "Bearer " + live.pass, "content-type": "application/json", origin: ORIGIN }, ...(method === "POST" ? { body: "{}" } : {}) }));
  }
  assert.equal(reached, 0, "no route calls endAllLogins");
});

test("1.32 endAllLogins, stated: a web sign-in whose provider step ended before the call and whose take comes after starts at the take and lives", async () => {
  const lb = make(webConfig());
  const phone = await paidPhone(lb);
  const w = await webUpTo(lb, "apple");
  clock += 1;
  await lb.endAllLogins(phone.pass);
  clock += 1;
  const r = await lb.webSignInTake({ loginId: w.started.loginId, secret: SECRET, resultCode: resultOf(w.cb) });
  assert.equal((await lb.check(r.pass)).k, phone.k);
});
