import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, createSign, type KeyObject } from "node:crypto";
import { createServer } from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createKeyholes, createTeams, keyWindow, MemoryTeamStore, type TeamEvent, type TeamRules, type KeyholeRequest, type KeyholeEvent } from "./index.js";
import { brokerWindow } from "../window-broker/index.js";
import { readFileSync } from "node:fs";
import { aeadOpen } from "./aead.js";
import { verifies } from "./keyholes.js";
import { TeamError } from "./errors.js";
import { tokenChecker, type TokenRules } from "../identity.js";

const APP = "dev.example.app";
const ORIGIN = "https://api.example.com";
const T0 = 1_795_000_000_000;
const N = BigInt("0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");

const b64u = (b: Buffer | Uint8Array) => Buffer.from(b).toString("base64url");
const sha = (t: string | Buffer) => b64u(createHash("sha256").update(t).digest());
interface Dev { priv: KeyObject; pub: string }
const pubOf = (priv: KeyObject): string => { const jwk = createPublicKey(priv).export({ format: "jwk" }); return b64u(Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")])); };
const fresh = (): Dev => { const priv = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey; return { priv, pub: pubOf(priv) }; };
const lowS = (b: Buffer) => { const s = BigInt("0x" + b.subarray(32).toString("hex")); return s > N / 2n ? Buffer.concat([b.subarray(0, 32), Buffer.from((N - s).toString(16).padStart(64, "0"), "hex")]) : b; };
const sig = (d: Dev, text: string) => b64u(lowS(sign("sha256", Buffer.from(text), { key: d.priv, dsaEncoding: "ieee-p1363" })));
const rid = (n = 16) => b64u(randomBytes(n));

interface SignOpts { t?: number; n?: string }
function signedReq(d: Dev, path: string, body: unknown, at: number, o: SignOpts = {}): KeyholeRequest {
  const bytes = new Uint8Array(Buffer.from(typeof body === "string" ? body : JSON.stringify(body)));
  const t = o.t ?? at, n = o.n ?? rid();
  const text = ["lbk1", "req", APP, d.pub, "POST", path, b64u(createHash("sha256").update(bytes).digest()), ORIGIN, String(t), n].join("\n");
  return { method: "POST", path, headers: { "Login-Billing-Key": `v1 k=${d.pub} t=${t} n=${n} s=${sig(d, text)}` }, body: bytes };
}
const addOf = (signer: Dev, key: string, issued: number, role = "child") => {
  const a = { key, role, issued, signer: signer.pub };
  return { ...a, s: sig(signer, ["lbk1", "add", APP, a.key, a.role, String(a.issued), a.signer].join("\n")) };
};
const untilStatement = (d: Dev, team: string, until: number, issued: number) => ({ until, issued, signer: d.pub, s: sig(d, ["lbk1", "until", APP, team, String(until), String(issued), d.pub].join("\n")) });

// ---- identity tokens: a test RSA key and a fake fetch of the provider's keys
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = rsa.publicKey.export({ format: "jwk" });
const fakeFetch = (async (url: string) => {
  if (!String(url).includes("googleapis.com") && !String(url).includes("appleid.apple.com")) throw new Error("unexpected url");
  return new Response(JSON.stringify({ keys: [{ kid: "k1", kty: "RSA", n: jwk.n, e: jwk.e }] }), { status: 200 });
}) as unknown as typeof fetch;
function token(o: { provider?: "google" | "apple"; sub?: string; nonce: string; aud?: string; exp?: number; iat?: number; iss?: string; kid?: string }, at = T0): string {
  const provider = o.provider ?? "google";
  const head = b64u(Buffer.from(JSON.stringify({ alg: "RS256", kid: o.kid ?? "k1" })));
  const body = b64u(Buffer.from(JSON.stringify({ iss: o.iss ?? (provider === "google" ? "https://accounts.google.com" : "https://appleid.apple.com"), aud: o.aud ?? (provider === "google" ? "g-aud" : "a-aud"), sub: o.sub ?? "sub-1", iat: Math.floor(at / 1000) - 5, exp: Math.floor(at / 1000) + 3000, nonce: o.nonce, ...(o.exp !== undefined ? { exp: o.exp } : {}), ...(o.iat !== undefined ? { iat: o.iat } : {}) })));
  const s = createSign("RSA-SHA256").update(head + "." + body).sign(rsa.privateKey);
  return head + "." + body + "." + b64u(s);
}

const refuseCode = (code: string): never => { throw Object.assign(new Error(code), { code }); };

function setup(rules: Partial<TeamRules> = {}, providerFetch: typeof fetch = fakeFetch) {
  const clock = { t: T0 };
  const now = () => clock.t;
  const store = new MemoryTeamStore(now);
  const khEvents: KeyholeEvent[] = [];
  const events: TeamEvent[] = [];
  let ids = 0;
  const kh = createKeyholes({ appId: APP, origin: ORIGIN, store, now, onEvent: (e) => { khEvents.push(e); }, random: (n) => new Uint8Array(n).fill(++ids) });
  const keys = { k1: new Uint8Array(32).fill(1), k2: new Uint8Array(32).fill(2) };
  const win = keyWindow({ keys, current: "k1" });
  const teams = createTeams({ appId: APP, origin: ORIGIN, store, keyholes: kh, window: win, audiences: { google: ["g-aud"], apple: ["a-aud"] }, rules: { inactiveDays: 400, ...rules }, now, fetch: providerFetch, onEvent: (e) => { events.push(e); } });
  const call = async (d: Dev, route: string, body: unknown = {}, o: SignOpts = {}) => {
    const r = await teams.handle(signedReq(d, "/p/" + route, body, clock.t, o));
    return { status: r.status, body: (await r.json()) as Record<string, any>, headers: r.headers };
  };
  const unsigned = async (route: string, body: unknown) => {
    const r = await teams.handle({ method: "POST", path: "/p/" + route, headers: {}, body: new Uint8Array(Buffer.from(JSON.stringify(body))) });
    return { status: r.status, body: (await r.json()) as Record<string, any> };
  };
  return { clock, store, kh, win, keys, teams, events, khEvents, call, unsigned };
}
type S = ReturnType<typeof setup>;

interface Member { d: Dev; R: Dev; team: string; entry: string; kauth: string; v: string; name: string; rblob: string }
const secretFields = () => ({ kind: "password", v: rid(32), kauth: rid(32), rblob: rid(60) });

async function create(s: S, name = "alice"): Promise<Member> {
  const d = fresh(), R = fresh(), f = secretFields();
  const team = rid();
  const r = await s.call(d, "team/create", { team, add: addOf(R, d.pub, s.clock.t), nameHash: sha(name), ...f });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.team, team);
  return { d, R, team: r.body.team, entry: r.body.entry, kauth: f.kauth, v: f.v, name, rblob: f.rblob };
}
/** The representative gets a writable-until a month ahead. */
async function pay(s: S, rep: Member, days = 31) {
  const until = s.clock.t + days * 86_400_000;
  const r = await s.call(rep.d, "team/until", untilStatement(rep.d, rep.team, until, s.clock.t));
  assert.equal(r.status, 200, JSON.stringify(r.body));
  return until;
}
async function makeInvite(s: S, by: Member) { const r = await s.call(by.d, "team/invite", {}); assert.equal(r.status, 200); return r.body as { id: string; team: string; secret: string }; }
async function qrOf(s: S, inv: { team: string; secret: string }) { return s.unsigned("team/qr", { team: inv.team, invite: inv.secret }); }
async function joinAs(s: S, inv: { team: string; secret: string }, name: string, o: { q?: string; fields?: Record<string, unknown> } = {}): Promise<Member & { status: number; error?: string }> {
  const q = o.q ?? (await qrOf(s, inv)).body.q;
  const d = fresh(), R = fresh(), f = secretFields();
  const r = await s.call(d, "team/join", { team: inv.team, q, add: addOf(R, d.pub, s.clock.t), nameHash: sha(name), ...f, ...(o.fields ?? {}) });
  return { d, R, team: inv.team, entry: r.body.entry, kauth: f.kauth, v: f.v, name, rblob: f.rblob, status: r.status, error: r.body.error };
}
/** A device an earlier, finished recovery left in the entry: no open recovery note names it (SEC-150: keys/accept admits only a key a recovery named). */
const addOlder = (s: S, m: Member, d: Dev) => s.store.write({ set: [[d.pub, { entry: m.entry, role: "child" }]], delete: [] });

async function team3(s: S) {
  const rep = await create(s);
  await pay(s, rep);
  const inv = await makeInvite(s, rep);
  const bob = await joinAs(s, inv, "bob");
  assert.equal(bob.status, 200);
  const carol = await joinAs(s, inv, "carol");
  assert.equal(carol.status, 200);
  return { rep, bob, carol, inv };
}

test("create: the creator is the representative, the entry is R's with D as its child, the secret is kept wrapped and no name is kept", async () => {
  const s = setup();
  const rep = await create(s);
  assert.equal(s.events[0]?.type, "team-created");
  assert.deepEqual(await s.store.keyhole(rep.R.pub), { entry: rep.entry, role: "parent" });
  assert.deepEqual(await s.store.keyhole(rep.d.pub), { entry: rep.entry, role: "child" });
  const m = s.store.record("member:" + rep.entry) as any;
  assert.equal(m.role, "representative"); assert.equal(m.nameHash, sha("alice"));
  const dump = JSON.stringify([...s.store.records("")]);
  assert.ok(!dump.includes("alice") && !dump.includes(rep.kauth) && !dump.includes(rep.rblob), "no name, no kauth, no blob in clear");
  const me = await s.call(rep.d, "team/me");
  assert.equal(me.body.role, "representative"); assert.equal(me.body.writable, false); assert.equal(me.body.until, null);
  assert.deepEqual(me.body.representativeKeys, [rep.d.pub]);
  assert.equal((await s.call(fresh(), "team/me")).body.error, "not_signed_in");
});

test("create: a key already in an entry, a bad add, a bad blob and a second R that is a keyhole are refused", async () => {
  const s = setup();
  const rep = await create(s);
  const R = fresh();
  assert.equal((await s.call(rep.d, "team/create", { team: rid(), add: addOf(R, rep.d.pub, s.clock.t), nameHash: sha("x"), ...secretFields() })).body.error, "already_in_entry");
  const d = fresh();
  for (const [name, body, code] of [
    ["add of another key", { team: rid(), add: addOf(R, fresh().pub, s.clock.t), nameHash: sha("x"), ...secretFields() }, "add_not_yours"],
    ["add by a keyhole", { team: rid(), add: addOf(rep.R, d.pub, s.clock.t), nameHash: sha("x"), ...secretFields() }, "add_invalid"],
    ["role parent", { team: rid(), add: addOf(R, d.pub, s.clock.t, "parent"), nameHash: sha("x"), ...secretFields() }, "add_invalid"],
    ["old add", { team: rid(), add: addOf(R, d.pub, s.clock.t - 700_000), nameHash: sha("x"), ...secretFields() }, "time_off"],
    ["short blob", { team: rid(), add: addOf(fresh(), d.pub, s.clock.t), nameHash: sha("x"), ...secretFields(), rblob: rid(10) }, "secret_invalid"],
    ["bad hash", { team: rid(), add: addOf(fresh(), d.pub, s.clock.t), nameHash: "x", ...secretFields() }, "bad_request"],
  ] as const) assert.equal((await s.call(d, "team/create", body)).body.error, code, name);
  const add = addOf(R, d.pub, s.clock.t), f = secretFields();
  const teamId = rid();
  assert.equal((await s.call(d, "team/create", { team: teamId, add, nameHash: sha("x"), ...f })).status, 200);
  const d3 = fresh();
  assert.equal((await s.call(d3, "team/create", { team: teamId, add: addOf(fresh(), d3.pub, s.clock.t), nameHash: sha("z"), ...secretFields() })).body.error, "bad_request", "a team id already used");
  const d2 = fresh();
  assert.equal((await s.call(d2, "team/create", { team: rid(), add: addOf(R, d2.pub, s.clock.t), nameHash: sha("y"), ...secretFields() })).body.error, "add_invalid", "R is a keyhole now");
});

test("invite and team/qr: refused while unpaid, q lives 10 minutes, a demoted or removed maker voids the URL, a revoked invite is dead", async () => {
  const s = setup();
  const rep = await create(s);
  const inv = await makeInvite(s, rep);
  assert.equal((await qrOf(s, inv)).body.error, "team_not_paid");
  await pay(s, rep);
  const q1 = await qrOf(s, inv);
  assert.equal(q1.status, 200); assert.equal(q1.body.exp, s.clock.t + 600_000);
  assert.equal((await s.unsigned("team/qr", { team: inv.team, invite: rid() })).body.error, "invite_invalid");
  assert.equal((await s.unsigned("team/qr", { team: rid(), invite: inv.secret })).body.error, "invite_invalid");
  // q expired
  s.clock.t += 600_001;
  const bob0 = await joinAs(s, inv, "bob", { q: q1.body.q });
  assert.equal(bob0.error, "qr_expired");
  // the writable-until passes: no QR (inviteNeedsPaid default on)
  s.clock.t += 40 * 86_400_000;
  assert.equal((await qrOf(s, inv)).body.error, "team_not_paid");
  await pay(s, rep);
  // an administrator's URL dies with the administrator's role
  const bob = await joinAs(s, inv, "bob");
  assert.equal(bob.status, 200);
  assert.equal((await s.call(rep.d, "team/role", { member: bob.entry, role: "administrator" })).status, 200);
  const adminInv = await makeInvite(s, bob);
  assert.equal((await qrOf(s, adminInv)).status, 200);
  assert.equal((await s.call(rep.d, "team/role", { member: bob.entry, role: "member" })).status, 200);
  assert.equal((await qrOf(s, adminInv)).body.error, "invite_invalid");
  // revoke by the maker; a plain member cannot
  const inv2 = await makeInvite(s, rep);
  assert.equal((await s.call(bob.d, "team/invite/revoke", { id: inv2.id })).body.error, "not_allowed");
  assert.equal((await s.call(rep.d, "team/invite/revoke", { id: inv2.id })).status, 200);
  assert.equal((await qrOf(s, inv2)).body.error, "invite_invalid");
});

test("inviteNeedsPaid off: a QR is shown for an unpaid team", async () => {
  const s = setup({ inviteNeedsPaid: false });
  const rep = await create(s);
  const inv = await makeInvite(s, rep);
  assert.equal((await qrOf(s, inv)).status, 200);
});

test("join: good, taken name, bad add, key already in an entry, the QR's attempts are counted, no q is no join", async () => {
  const s = setup();
  const rep = await create(s);
  await pay(s, rep);
  const inv = await makeInvite(s, rep);
  const bob = await joinAs(s, inv, "Bob");
  assert.equal(bob.status, 200);
  assert.deepEqual(await s.store.keyhole(bob.R.pub), { entry: bob.entry, role: "parent" });
  assert.equal(s.events.at(-1)?.type, "member-joined");
  assert.equal((s.store.record("member:" + bob.entry) as any).role, "member");
  assert.equal((await joinAs(s, inv, "Bob")).error, "name_taken"); // the hash is of the normalised name, which the device makes; the same hash is the same name
  const q = (await qrOf(s, inv)).body.q;
  const sameHash = await s.call(fresh(), "team/join", { team: inv.team, q, add: addOf(fresh(), "x", s.clock.t), nameHash: sha("Bob"), ...secretFields() });
  assert.ok(["name_taken", "add_not_yours"].includes(sameHash.body.error));
  const d = fresh();
  assert.equal((await s.call(d, "team/join", { team: inv.team, q, add: addOf(fresh(), fresh().pub, s.clock.t), nameHash: sha("zed"), ...secretFields() })).body.error, "add_not_yours");
  assert.equal((await s.call(d, "team/join", { team: inv.team, q, add: { ...addOf(fresh(), d.pub, s.clock.t), s: rid(64) }, nameHash: sha("zed"), ...secretFields() })).body.error, "add_invalid");
  assert.equal((await s.call(bob.d, "team/join", { team: inv.team, q, add: addOf(fresh(), bob.d.pub, s.clock.t), nameHash: sha("zed"), ...secretFields() })).body.error, "already_in_entry");
  const add = addOf(fresh(), d.pub, s.clock.t);
  assert.equal((await s.call(d, "team/join", { team: inv.team, q, add, nameHash: sha("zed"), ...secretFields() })).status, 200);
  assert.equal((await s.call(fresh(), "team/join", { team: inv.team, q: rid(), add: addOf(fresh(), "x", s.clock.t), nameHash: sha("w"), ...secretFields() })).body.error, "qr_expired");
  // 30 attempts per q
  const q2 = (await qrOf(s, inv)).body.q;
  let last = "";
  for (let i = 0; i < 31; i++) last = (await s.call(fresh(), "team/join", { team: inv.team, q: q2, add: addOf(fresh(), "x", s.clock.t), nameHash: sha("n" + i), ...secretFields() })).body.error;
  assert.equal(last, "too_many_attempts");
});

test("a replayed add is add_used and a request replayed is key_replayed", async () => {
  const s = setup();
  const rep = await create(s);
  await pay(s, rep);
  const inv = await makeInvite(s, rep);
  const q = (await qrOf(s, inv)).body.q;
  const d = fresh(), R = fresh(), add = addOf(R, d.pub, s.clock.t);
  const body = { team: inv.team, q, add, nameHash: sha("bob"), ...secretFields() };
  assert.equal((await s.call(d, "team/join", body)).status, 200);
  const d2 = fresh();
  // the same signed add text for the same key cannot be used twice (the key is in an entry now, but the add record is spent first)
  assert.equal((await s.call(d, "team/join", { ...body, nameHash: sha("bob2") })).body.error, "already_in_entry");
  const req = signedReq(rep.d, "/p/team/me", {}, s.clock.t);
  assert.equal((await s.teams.handle(req)).status, 200);
  assert.equal((await (await s.teams.handle(req)).json() as any).error, "key_replayed");
  void d2;
});

test("join on the Apple/Google path: the token's nonce, audience, issuer, expiry and signature are checked; the name is never in the store", async () => {
  const s = setup();
  const rep = await create(s);
  await pay(s, rep);
  const inv = await makeInvite(s, rep);
  const sent: string[] = [];
  const attempt = async (name: string, mk: (nonce: string) => string, provider = "google") => {
    const q = (await qrOf(s, inv)).body.q;
    const d = fresh(), R = fresh();
    const nonce = sha(`lbt1|join|${q}|${d.pub}`);
    const r = await s.call(d, "team/join", { team: inv.team, q, add: addOf(R, d.pub, s.clock.t), nameHash: sha(name), kind: provider, v: rid(32), rblob: rid(60), token: sent[sent.push(mk(nonce)) - 1] });
    return r.body;
  };
  assert.equal((await attempt("g1", (n) => token({ nonce: n }))).role, "member");
  assert.equal((await attempt("g2", (n) => token({ nonce: n, provider: "apple" }), "apple")).role, "member");
  assert.equal((await attempt("g3", () => token({ nonce: "wrong" }))).error, "token_invalid");
  assert.equal((await attempt("g4", (n) => token({ nonce: n, aud: "other" }))).error, "token_invalid");
  assert.equal((await attempt("g5", (n) => token({ nonce: n, iss: "https://evil.example" }))).error, "token_invalid");
  assert.equal((await attempt("g6", (n) => token({ nonce: n, exp: Math.floor(T0 / 1000) - 1000 }))).error, "token_invalid");
  assert.equal((await attempt("g7", (n) => token({ nonce: n, iat: Math.floor(T0 / 1000) + 1000 }))).error, "token_invalid");
  assert.equal((await attempt("g8", (n) => token({ nonce: n, sub: "" }))).error, "token_invalid");
  assert.equal((await attempt("g9", (n) => token({ nonce: n, kid: "zzz" }))).error, "token_invalid");
  assert.equal((await attempt("g10", (n) => token({ nonce: n }).slice(0, -4) + "AAAA")).error, "token_invalid");
  assert.equal((await attempt("g11", (n) => token({ nonce: n, provider: "apple" }), "google")).error, "token_invalid"); // an Apple token is no Google token
  const dump = JSON.stringify([...s.store.records("")]);
  assert.ok(!dump.includes("sub-1") && sent.every((t) => !dump.includes(t.slice(0, 40))), "no subject and no token is kept");
});

test("a provider whose keys cannot be fetched is token_unavailable, not token_invalid", async () => {
  const s = setup();
  const down = createTeams({ appId: APP, origin: ORIGIN, store: s.store, keyholes: s.kh, window: s.win, audiences: { google: ["g-aud"], apple: [] }, rules: { inactiveDays: 400 }, now: () => s.clock.t, fetch: (async () => { throw new Error("offline"); }) as unknown as typeof fetch });
  const d = fresh(), R = fresh();
  const n = rid();
  const r = await down.handle(signedReq(d, "/p/team/create", { team: rid(), add: addOf(R, d.pub, s.clock.t), nameHash: sha("a"), kind: "google", v: rid(32), rblob: rid(60), token: token({ nonce: sha(`lbt1|create|${n}|${d.pub}`) }) }, s.clock.t, { n }));
  assert.equal(r.status, 503); assert.equal(((await r.json()) as any).error, "token_unavailable");
});

test("create on the provider path uses the request's own nonce as q", async () => {
  const s = setup();
  const d = fresh(), R = fresh(), n = rid();
  const r = await s.call(d, "team/create", { team: rid(), add: addOf(R, d.pub, s.clock.t), nameHash: sha("a"), kind: "apple", v: rid(32), rblob: rid(60), token: token({ provider: "apple", nonce: sha(`lbt1|create|${n}|${d.pub}`) }) }, { n });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const d2 = fresh(), n2 = rid();
  const bad = await s.call(d2, "team/create", { team: rid(), add: addOf(fresh(), d2.pub, s.clock.t), nameHash: sha("b"), kind: "apple", v: rid(32), rblob: rid(60), token: token({ provider: "apple", nonce: sha(`lbt1|create|${rid()}|${d2.pub}`) }) }, { n: n2 });
  assert.equal(bad.body.error, "token_invalid");
});

// ---- recovery

async function recoverPlan(s: S, inv: { team: string; secret: string }, m: Member, kauth = m.kauth, o: { d?: Dev } = {}) {
  const q = (await qrOf(s, inv)).body.q;
  const d = o.d ?? fresh();
  const b = await s.call(d, "team/recover/begin", { team: inv.team, q, nameHash: sha(m.name) });
  const r = await s.call(d, "team/recover", { team: inv.team, q, nameHash: sha(m.name), kauth });
  return { d, begin: b, rec: r };
}

test("recover: begin answers v, recover answers the blob and R's key after the proof, and writes a note; an unknown name answers like a known one", async () => {
  const s = setup();
  const { rep, bob, inv } = await team3(s);
  const { d, begin, rec } = await recoverPlan(s, inv, bob);
  assert.equal(begin.body.kind, "password"); assert.equal(begin.body.v, bob.v);
  assert.equal(rec.status, 200, JSON.stringify(rec.body));
  assert.equal(rec.body.entry, bob.entry); assert.equal(rec.body.rpub, bob.R.pub); assert.equal(rec.body.rblob, bob.rblob);
  assert.equal(s.events.at(-1)?.type, "recovered");
  // the device finishes with keys/accept signed by D and the add by R
  const acc = await s.call(d, "keys/accept", { add: addOf(bob.R, d.pub, s.clock.t) });
  assert.equal(acc.status, 200, JSON.stringify(acc.body));
  assert.deepEqual(await s.store.keyhole(d.pub), { entry: bob.entry, role: "child" });
  // unknown name: the same shape, and recover is recover_failed
  const q = (await qrOf(s, inv)).body.q, d2 = fresh();
  const ghost = await s.call(d2, "team/recover/begin", { team: inv.team, q, nameHash: sha("nobody") });
  assert.equal(ghost.status, 200); assert.equal(ghost.body.kind, "password"); assert.equal(ghost.body.v.length, 43);
  assert.deepEqual((await s.call(d2, "team/recover/begin", { team: inv.team, q, nameHash: sha("nobody") })).body, ghost.body, "stable");
  assert.equal((await s.call(d2, "team/recover", { team: inv.team, q, nameHash: sha("nobody"), kauth: rid(32) })).body.error, "recover_failed");
  void rep;
});

test("recover: a wrong proof is recover_failed; 5 failures lock 15 minutes (Retry-After), doubling; a good proof clears; 10 per hour", async () => {
  const s = setup();
  const { bob, inv } = await team3(s);
  const bad = async () => { const q = (await qrOf(s, inv)).body.q; return s.call(fresh(), "team/recover", { team: inv.team, q, nameHash: sha("bob"), kauth: rid(32) }); };
  for (let i = 0; i < 4; i++) assert.equal((await bad()).body.error, "recover_failed");
  const fifth = await bad();
  assert.equal(fifth.body.error, "recover_failed");
  const locked = await bad();
  assert.equal(locked.status, 429); assert.equal(locked.body.error, "too_many_attempts"); assert.equal(locked.headers.get("retry-after"), String(15 * 60));
  const good = await recoverPlan(s, inv, bob);
  assert.equal(good.rec.status, 429, "a right proof is refused while locked");
  s.clock.t += 15 * 60_000 + 1;
  assert.equal((await bad()).body.error, "recover_failed"); // 6th: lock doubles
  const second = await bad();
  assert.equal(second.status, 429); assert.equal(second.headers.get("retry-after"), String(30 * 60));
  s.clock.t += 30 * 60_000 + 1;
  const ok = await recoverPlan(s, inv, bob);
  assert.equal(ok.rec.status, 200, JSON.stringify(ok.rec.body));
  // a success clears the failures: the next wrong proof is not locked at once
  assert.equal((await bad()).body.error, "recover_failed");
  // the hourly limit (10 calls of begin and recover)
  s.clock.t += 2 * 3_600_000;
  let code = "";
  for (let i = 0; i < 12; i++) { const q = (await qrOf(s, inv)).body.q; code = (await s.call(fresh(), "team/recover/begin", { team: inv.team, q, nameHash: sha("bob") })).body.error ?? "ok"; }
  assert.equal(code, "too_many_attempts");
});

test("SEC-290: R cannot leave, move out or be admitted out of its team entry; the older device keeps cancel, rekey and recover", async () => {
  const s = setup();
  const { bob, inv } = await team3(s);
  const old = fresh();
  addOlder(s, bob, old);
  const thief = await recoverPlan(s, inv, bob);
  assert.equal((await s.call(thief.d, "keys/accept", { add: addOf(bob.R, thief.d.pub, s.clock.t) })).status, 200);
  // an outside (non-team) entry with its own parent
  const outside = fresh();
  assert.equal((await s.call(outside, "keys/start", { role: "parent" })).status, 200);
  const keysOf = async () => (await s.store.keys(bob.entry)).map((h) => [h.key, h.role]).sort();
  const before = await keysOf();
  const refused = async (d: Dev, route: string, body: unknown) => {
    const r = await s.call(d, route, body);
    assert.deepEqual([r.status, r.body.error], [403, "team_entry"], route);
    assert.deepEqual(await keysOf(), before, route);
  };
  await refused(bob.R, "keys/leave", {});
  await refused(bob.R, "keys/accept", { add: addOf(outside, bob.R.pub, s.clock.t) });
  await refused(bob.d, "keys/accept", { add: addOf(outside, bob.d.pub, s.clock.t) });
  await refused(outside, "keys/admit", { add: addOf(outside, bob.R.pub, s.clock.t) });
  assert.equal((await s.call(bob.R, "keys/accept", {})).status, 400);
  assert.equal((await s.call(outside, "keys/admit", {})).status, 400);
  // the older device still cancels, re-keys, and a fresh recovery still finds R
  const R2 = fresh(), R3 = fresh();
  const body = (R: Dev) => ({ add: addOf(R, old.pub, s.clock.t), ...secretFields(), v: rid(32), rblob: rid(60) });
  const c = await s.call(old, "team/cancel-recovery", body(R2));
  assert.equal(c.status, 200, JSON.stringify(c.body));
  assert.equal(await s.store.keyhole(thief.d.pub), undefined);
  const k = body(R3);
  assert.equal((await s.call(old, "team/rekey", k)).status, 200);
  assert.equal((await recoverPlan(s, inv, bob, k.kauth)).rec.body.rpub, R3.pub);
  // a child's leave still removes only itself
  assert.equal((await s.call(old, "keys/leave")).status, 200);
  assert.equal(await s.store.keyhole(old.pub), undefined);
  assert.ok(await s.store.keyhole(R3.pub));
});

test("cancel: an older device key removes the recovered key, re-keys, and drops the delayed removal; the recovered key cannot cancel", async () => {
  const s = setup();
  const { rep, bob, inv } = await team3(s);
  // bob has an older second device
  const old = fresh();
  addOlder(s, bob, old);
  // a thief with the password recovers and asks to drop the other devices
  const thief = await recoverPlan(s, inv, bob);
  assert.equal(thief.rec.status, 200);
  assert.equal((await s.call(thief.d, "keys/accept", { add: addOf(bob.R, thief.d.pub, s.clock.t) })).status, 200);
  const others = await s.call(bob.R, "keys/others", {});
  assert.equal(others.status, 200); assert.equal(others.body.pending, true); assert.equal(others.body.removed, 0);
  assert.ok(await s.store.keyhole(bob.d.pub) && await s.store.keyhole(old.pub), "nothing removed yet");
  // the recovered key may not cancel; nor may a stranger
  const R2 = fresh(), f = secretFields();
  const cancelBody = (d: Dev) => ({ add: addOf(R2, d.pub, s.clock.t), ...f, v: rid(32), rblob: rid(60) });
  assert.equal((await s.call(thief.d, "team/cancel-recovery", cancelBody(thief.d))).body.error, "not_allowed");
  // the older device cancels: the thief's key and the old parent go, the old devices stay under R2
  const c = await s.call(old, "team/cancel-recovery", cancelBody(old));
  assert.equal(c.status, 200, JSON.stringify(c.body));
  assert.equal(await s.store.keyhole(thief.d.pub), undefined);
  assert.equal(await s.store.keyhole(bob.R.pub), undefined);
  assert.deepEqual(await s.store.keyhole(R2.pub), { entry: bob.entry, role: "parent" });
  assert.deepEqual(await s.store.keyhole(bob.d.pub), { entry: bob.entry, role: "child" });
  assert.equal(s.events.at(-1)?.type, "recovery-cancelled");
  // the pending removal is gone: even after the hold nothing is executed
  s.clock.t += 80 * 3_600_000;
  assert.equal((await s.teams.sweep()).executed, 0);
  assert.ok(await s.store.keyhole(bob.d.pub) && await s.store.keyhole(old.pub));
  void rep;
});

test("keys/others by R after a recovery is executed only after the hold (at the next team call or sweep)", async () => {
  const s = setup();
  const { bob, inv } = await team3(s);
  const old = fresh();
  addOlder(s, bob, old);
  const re = await recoverPlan(s, inv, bob);
  assert.equal((await s.call(re.d, "keys/accept", { add: addOf(bob.R, re.d.pub, s.clock.t) })).status, 200);
  const first = await s.call(bob.R, "keys/others", {});
  assert.equal(first.body.pending, true); assert.equal(first.body.executeAt, (await s.store.records("note:"))[0] ? (s.store.records("note:")[0]![1] as any).at + 72 * 3_600_000 : -1);
  s.clock.t += 71 * 3_600_000;
  assert.equal((await s.call(re.d, "team/me")).status, 200);
  assert.ok(await s.store.keyhole(bob.d.pub), "still there before the hold ends");
  s.clock.t += 2 * 3_600_000;
  assert.equal((await s.call(old, "team/me")).body.error, "not_signed_in", "the lost device's own call is the one that runs the removal: it gets no last answer");
  assert.equal((await s.call(re.d, "team/me")).status, 200, "the recovered device is the one that asked: it stays");
  const rest = s.store.keys(bob.entry).map((h) => h.key).sort();
  assert.deepEqual(rest, [bob.R.pub, re.d.pub].sort(), "the older devices are out, R and the recovered device stay");
  assert.equal(await s.store.keyhole(old.pub), undefined);
  assert.equal(s.events.filter((e) => e.type === "recovered").length >= 2, true);
});

test("rekey: a device key (not a note's new key) replaces R and the secret; the notes stay", async () => {
  const s = setup();
  const { bob, inv } = await team3(s);
  const R2 = fresh(), f = secretFields();
  const r = await s.call(bob.d, "team/rekey", { add: addOf(R2, bob.d.pub, s.clock.t), ...f });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(await s.store.keyhole(bob.R.pub), undefined);
  assert.deepEqual(await s.store.keyhole(R2.pub), { entry: bob.entry, role: "parent" });
  const begin = await recoverPlan(s, inv, bob, f.kauth);
  assert.equal(begin.begin.body.v, f.v); assert.equal(begin.rec.status, 200); assert.equal(begin.rec.body.rblob, f.rblob); assert.equal(begin.rec.body.rpub, R2.pub);
  // the recovered key is now a note's newKey: it may not rekey
  assert.equal((await s.call(begin.d, "keys/accept", { add: addOf(R2, begin.d.pub, s.clock.t) })).status, 200);
  assert.equal((await s.call(begin.d, "team/rekey", { add: addOf(fresh(), begin.d.pub, s.clock.t), ...secretFields() })).body.error, "not_allowed");
});

// ---- roles

test("the rights matrix", async () => {
  const s = setup();
  const { rep, bob, carol } = await team3(s);
  const dave = await (async () => { const inv = await makeInvite(s, rep); return joinAs(s, inv, "dave"); })();
  // member: no invites, no roles, no removal
  for (const [route, body] of [["team/invite", {}], ["team/invite/list", {}], ["team/role", { member: carol.entry, role: "administrator" }], ["team/remove", { member: carol.entry }]] as const)
    assert.equal((await s.call(bob.d, route, body)).body.error, "not_allowed", route);
  assert.equal((await s.call(bob.d, "team/until", untilStatement(bob.d, bob.team, s.clock.t + 1000, s.clock.t))).body.error, "until_signer");
  // representative makes bob an administrator
  assert.equal((await s.call(rep.d, "team/role", { member: bob.entry, role: "administrator" })).status, 200);
  assert.equal((await s.call(bob.d, "team/invite", {})).status, 200);
  assert.equal((await s.call(bob.d, "team/invite/list", {})).body.invites.length, 1);
  assert.equal((await s.call(rep.d, "team/invite/list", {})).body.invites.length >= 2, true);
  // administrator: removes members only, never the representative or another administrator
  assert.equal((await s.call(bob.d, "team/role", { member: carol.entry, role: "administrator" })).body.error, "not_allowed");
  assert.equal((await s.call(bob.d, "team/remove", { member: rep.entry })).body.error, "not_allowed");
  assert.equal((await s.call(rep.d, "team/role", { member: carol.entry, role: "administrator" })).status, 200);
  assert.equal((await s.call(bob.d, "team/remove", { member: carol.entry })).body.error, "not_allowed");
  assert.equal((await s.call(bob.d, "team/remove", { member: dave.entry })).status, 200);
  assert.equal(await s.store.keyhole(dave.d.pub), undefined, "the whole entry goes");
  assert.equal(s.store.record("member:" + dave.entry), undefined);
  assert.equal(s.store.record(`name:${rep.team}:${sha("dave")}`), undefined);
  assert.equal((await s.call(dave.d, "team/me")).body.error, "not_signed_in");
  // a member of another team is not a member here
  const other = await create(s, "zoe");
  assert.equal((await s.call(rep.d, "team/remove", { member: other.entry })).body.error, "not_member");
  // the representative cannot remove itself or leave; it hands over first
  assert.equal((await s.call(rep.d, "team/remove", { member: rep.entry })).body.error, "not_allowed");
  assert.equal((await s.call(rep.d, "team/leave", {})).body.error, "last_representative");
  assert.equal((await s.call(rep.d, "team/role", { member: bob.entry, role: "representative" })).status, 200);
  assert.equal((s.store.record("member:" + rep.entry) as any).role, "administrator");
  assert.equal((s.store.record("team:" + rep.team) as any).rep, bob.entry);
  assert.equal((await s.call(rep.d, "team/leave", {})).status, 200);
  assert.equal(s.events.some((e) => e.type === "member-left"), true);
  assert.equal((await s.call(bob.d, "team/role", { member: bob.entry, role: "member" })).body.error, "not_allowed");
});

test("team entries refuse what section 11 would allow: a parent add, a key of another entry, admit; others without a note acts at once", async () => {
  const s = setup();
  const { rep, bob, carol } = await team3(s);
  const d = fresh();
  assert.equal((await s.call(d, "keys/accept", { add: addOf(bob.R, d.pub, s.clock.t, "parent") })).body.error, "team_entry");
  // carol's device (in another entry) cannot be moved into bob's entry
  assert.equal((await s.call(carol.d, "keys/accept", { add: addOf(bob.R, carol.d.pub, s.clock.t) })).body.error, "team_entry");
  assert.equal((await s.call(bob.R, "keys/admit", { add: addOf(bob.R, fresh().pub, s.clock.t), consent: {} })).body.error, "team_entry");
  assert.equal((await s.call(bob.d, "keys/admit", { add: addOf(bob.R, fresh().pub, s.clock.t), consent: {} })).body.error, "team_entry");
  // a plain section-11 entry is untouched: start, accept, others
  const p = fresh(), c = fresh();
  assert.equal((await s.call(p, "keys/start", { role: "parent" })).status, 200);
  assert.equal((await s.call(c, "keys/accept", { add: addOf(p, c.pub, s.clock.t) })).status, 200);
  assert.deepEqual((await s.call(p, "keys/others", {})).body, { removed: 1 });
  // others by R with no open note: at once
  const extra = fresh();
  assert.equal((await s.call(extra, "keys/accept", { add: addOf(bob.R, extra.pub, s.clock.t) })).body.error, "team_entry", "no recovery named it: R's signature alone admits nothing (SEC-150)");
  addOlder(s, bob, extra);
  assert.deepEqual((await s.call(bob.R, "keys/others", {})).body, { removed: 2 });
  void rep;
});

// ---- until

test("until: only the representative's device, a later date wins, the cap, the skew, a bad signature, a changed text", async () => {
  const s = setup();
  const rep = await create(s);
  const u1 = s.clock.t + 10 * 86_400_000, u2 = s.clock.t + 20 * 86_400_000;
  assert.equal((await s.call(rep.d, "team/until", untilStatement(rep.d, rep.team, u2, s.clock.t))).body.writable, true);
  const lower = await s.call(rep.d, "team/until", untilStatement(rep.d, rep.team, u1, s.clock.t));
  assert.equal(lower.status, 200); assert.equal(lower.body.until, u2, "never shortened");
  assert.equal((await s.call(rep.d, "team/until", untilStatement(rep.d, rep.team, s.clock.t + 401 * 86_400_000, s.clock.t))).body.error, "until_invalid");
  assert.equal((await s.call(rep.d, "team/until", untilStatement(rep.d, rep.team, u2 + 1000, s.clock.t - 700_000))).body.error, "until_invalid");
  const good = untilStatement(rep.d, rep.team, u2 + 1000, s.clock.t);
  assert.equal((await s.call(rep.d, "team/until", { ...good, until: good.until + 1 })).body.error, "until_invalid");
  assert.equal((await s.call(rep.d, "team/until", { ...good, s: rid(64) })).body.error, "until_invalid");
  assert.equal((await s.call(rep.d, "team/until", { ...good, signer: rep.R.pub })).body.error, "until_invalid");
  assert.equal((await s.call(rep.d, "team/until", untilStatement(rep.d, rid(), u2 + 1000, s.clock.t))).body.error, "until_invalid", "another team's text");
  const me = await s.call(rep.d, "team/me");
  assert.equal(me.body.until.until, u2); assert.equal(me.body.writableUntil, u2);
  s.clock.t = u2 + 1;
  assert.equal((await s.call(rep.d, "team/me")).body.writable, false);
  const v = await s.teams.verify(signedReq(rep.d, "/p/own", {}, s.clock.t));
  assert.equal(v.team, rep.team); assert.equal(v.role, "representative"); assert.equal(v.writable, false); assert.equal(v.writableUntil, u2);
});

// ---- data key

test("the data key: seal and open with the current version; removal rotates; reseal moves a record; retire drops an old version; team/key lists the live ones", async () => {
  const s = setup();
  const { rep, bob } = await team3(s);
  const plain = new Uint8Array(Buffer.from("secret data"));
  const rec1 = await s.teams.seal(rep.team, "row-1", plain);
  assert.equal(Buffer.from(rec1.subarray(0, 4)).toString(), "lbd1"); assert.equal(rec1[7], 1);
  assert.equal(Buffer.from(await s.teams.open(rep.team, "row-1", rec1)).toString(), "secret data");
  await assert.rejects(s.teams.open(rep.team, "row-2", rec1), "the context is bound");
  const keys1 = await s.call(bob.d, "team/key", {});
  assert.deepEqual(keys1.body.keys.map((k: any) => k.n), [1]);
  assert.equal(keys1.headers.get("cache-control"), "no-store");
  // removal rotates at once
  assert.equal((await s.call(rep.d, "team/remove", { member: bob.entry })).status, 200);
  assert.equal(s.events.at(-1)?.type, "key-rotated");
  const rec2 = await s.teams.seal(rep.team, "row-1", plain);
  assert.equal(rec2[7], 2);
  assert.equal(Buffer.from(await s.teams.open(rep.team, "row-1", rec1)).toString(), "secret data", "the old version still opens until retired");
  const moved = await s.teams.reseal(rep.team, "row-1", rec1);
  assert.equal(moved[7], 2);
  assert.deepEqual((await s.call(rep.d, "team/key", {})).body.keys.map((k: any) => k.n), [1, 2]);
  await s.teams.retire(rep.team, 1);
  await assert.rejects(s.teams.open(rep.team, "row-1", rec1));
  assert.deepEqual((await s.call(rep.d, "team/key", {})).body.keys.map((k: any) => k.n), [2]);
  await assert.rejects(s.teams.retire(rep.team, 2), "the current version is not retired");
  // a removed member's key is refused
  assert.equal((await s.call(bob.d, "team/key", {})).body.error, "not_signed_in");
});

test("the data key is rotated lazily after rotateDays, and withDataKey zeroes what it unwrapped", async () => {
  const s = setup({ rotateDays: 30 });
  const rep = await create(s);
  let held: Uint8Array | undefined;
  await s.teams.withDataKey(rep.team, ({ current, keys }) => { held = keys.get(current); assert.equal(held!.length, 32); assert.ok(held!.some((b) => b !== 0)); });
  assert.ok(held!.every((b) => b === 0), "zeroed after use");
  s.clock.t += 31 * 86_400_000;
  const rec = await s.teams.seal(rep.team, "x", new Uint8Array([1]));
  assert.equal(rec[7], 2, "rotated at the first use after the days passed");
  assert.deepEqual(await s.teams.sweep(), { rotated: 0, executed: 0, dropped: 0, deleted: 0 });
  s.clock.t += 31 * 86_400_000;
  assert.equal((await s.teams.sweep()).rotated, 1);
});

test("keyCacheSeconds keeps the unwrapped keys for that long and no longer; at most 600", async () => {
  const s = setup({ keyCacheSeconds: 5 });
  const rep = await create(s);
  const unwrap = s.win.unwrap.bind(s.win);
  const unwrapped: Uint8Array[] = [];
  s.win.unwrap = async (n, b, a) => { const k = await unwrap(n, b, a); unwrapped.push(k); return k; };
  await s.teams.withDataKey(rep.team, () => undefined);
  const cached = unwrapped.at(-1)!;
  await s.teams.withDataKey(rep.team, () => undefined);
  assert.equal(unwrapped.length, 1);
  assert.ok(cached.some((b) => b !== 0), "still held in the cache");
  s.clock.t += 6000;
  await s.teams.withDataKey(rep.team, () => undefined);
  assert.equal(unwrapped.length, 2);
  assert.ok(cached.every((b) => b === 0), "zeroed when the cache is dropped");
});

// ---- the window

test("keyWindow wraps and unwraps with the key's name, refuses a long aad and an empty or too large datum, and denies a changed blob", async () => {
  const keys = { a: new Uint8Array(32).fill(1), b: new Uint8Array(32).fill(2) };
  const w = keyWindow({ keys, current: "a" });
  const blob = await w.wrap("a", new Uint8Array([1, 2, 3]), "aad");
  assert.equal(blob.length, 12 + 3 + 16);
  assert.deepEqual([...(await w.unwrap("a", blob, "aad"))], [1, 2, 3]);
  await assert.rejects(w.unwrap("a", blob, "other"), (e: any) => e.code === "window_denied");
  await assert.rejects(w.unwrap("b", blob, "aad"), (e: any) => e.code === "window_denied");
  await assert.rejects(w.unwrap("zzz", blob, "aad"), (e: any) => e.code === "window_unavailable");
  await assert.rejects(w.wrap("a", new Uint8Array(0), "aad"), (e: any) => e.code === "bad_request");
  await assert.rejects(w.wrap("a", new Uint8Array(1025), "aad"), (e: any) => e.code === "bad_request");
  await assert.rejects(w.wrap("a", new Uint8Array(1), "x".repeat(257)), (e: any) => e.code === "bad_request");
  assert.throws(() => keyWindow({ keys, current: "nope" }));
});

test("rewrapAll moves every wrapped item to the new key, resumes after a failure and is idempotent", async () => {
  const s = setup();
  const { rep } = await team3(s);
  const rec = await s.teams.seal(rep.team, "x", new Uint8Array([9]));
  // the operator adds k2 and makes it current
  const win2 = keyWindow({ keys: s.keys, current: "k2" });
  const teams2 = createTeams({ appId: APP, origin: ORIGIN, store: s.store, keyholes: s.kh, window: win2, audiences: { google: [], apple: [] }, rules: { inactiveDays: 400 }, now: () => s.clock.t });
  let calls = 0;
  const flaky = { ...win2, wrap: async (n: string, d: Uint8Array, a: string) => { if (++calls === 3) throw new Error("boom"); return win2.wrap(n, d, a); } };
  const t3 = createTeams({ appId: APP, origin: ORIGIN, store: s.store, keyholes: s.kh, window: flaky, audiences: { google: [], apple: [] }, rules: { inactiveDays: 400 }, now: () => s.clock.t });
  await assert.rejects(t3.rewrapAll("k1", "k2"));
  const partial = await teams2.rewrapAll("k1", "k2");
  assert.equal(partial.remaining, 0);
  assert.equal((await teams2.rewrapAll("k1", "k2")).rewrapped, 0, "idempotent");
  for (const [, m] of s.store.records("member:")) assert.equal((m as any).secret.keyName, "k2");
  assert.equal(Buffer.from(await teams2.open(rep.team, "x", rec)).toString("hex"), "09");
  assert.equal((await s.call(rep.d, "team/me")).status, 200, "a member's secret opens through the window under k2 as well (recover needs it)");
});

test("brokerWindow names the OS error or the timeout in process, and not over HTTP", async () => {
  const dir = mkdtempSync(join(tmpdir(), "lb-errno-"));
  const path = join(dir, "s.sock");
  const open: { destroy(): void }[] = [];
  const server = createServer((c) => { open.push(c); });
  await new Promise<void>((r) => server.listen(path, r));
  try {
    await assert.rejects(brokerWindow({ socket: path, name: "x", timeoutMs: 50 }).wrap("x", new Uint8Array([1]), "a"), (e: any) => e.code === "window_unavailable" && e.errno === "ETIMEDOUT");
    await assert.rejects(brokerWindow({ socket: join(dir, "gone.sock"), name: "x" }).wrap("x", new Uint8Array([1]), "a"), (e: any) => e.errno === "ENOENT");
    const s = setup();
    const rep = await create(s);
    s.win.unwrap = async () => { throw new TeamError("window_unavailable", undefined, "ENOENT"); };
    const r = await s.call(rep.d, "team/key");
    assert.deepEqual({ status: r.status, body: r.body }, { status: 503, body: { error: "window_unavailable" } });
  } finally { for (const c of open) c.destroy(); server.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("brokerWindow speaks one JSON line over a unix socket: granted, denied, unknown-caller, no socket", async () => {
  const dir = mkdtempSync(join(tmpdir(), "lb-broker-"));
  const path = join(dir, "s.sock");
  const seen: any[] = [];
  let mode = "granted";
  const server = createServer((c) => {
    let buf = "";
    c.on("data", (d) => {
      buf += d.toString();
      if (!buf.includes("\n")) return;
      const req = JSON.parse(buf.split("\n")[0]!);
      seen.push(req);
      if (mode === "granted") c.end(JSON.stringify({ outcome: "granted", data: req.data }) + "\n");
      else c.end(JSON.stringify({ outcome: mode }) + "\n");
    });
  });
  await new Promise<void>((r) => server.listen(path, r));
  try {
    const w = brokerWindow({ socket: path, name: "master-v1" });
    assert.equal(w.current(), "master-v1");
    const out = await w.wrap("master-v1", new Uint8Array([1, 2, 3]), "aad-text");
    assert.deepEqual([...out], [1, 2, 3]);
    assert.deepEqual(seen[0], { op: "wrap", name: "master-v1", data: "AQID", aad: "aad-text" });
    assert.equal((await w.unwrap("master-v1", new Uint8Array([4]), "a")).length, 1);
    assert.equal(seen[1].op, "unwrap");
    mode = "denied";
    await assert.rejects(w.wrap("master-v1", new Uint8Array([1]), "a"), (e: any) => e.code === "window_denied" && e.status === 500);
    for (const m of ["unknown-caller", "not-registered", "error"]) { mode = m; await assert.rejects(w.wrap("master-v1", new Uint8Array([1]), "a"), (e: any) => e.code === "window_unavailable" && e.status === 503, m); }
  } finally { server.close(); rmSync(dir, { recursive: true, force: true }); }
  await assert.rejects(brokerWindow({ socket: join(dir, "gone.sock"), name: "x" }).wrap("x", new Uint8Array([1]), "a"), (e: any) => e.code === "window_unavailable");
});

test("a window that is down fails the call with window_unavailable and writes nothing", async () => {
  const s = setup();
  const rep = await create(s);
  const down = { current: () => "k1", wrap: async () => { throw new TeamError("window_unavailable"); }, unwrap: async () => { throw new Error("x"); } };
  const t = createTeams({ appId: APP, origin: ORIGIN, store: s.store, keyholes: s.kh, window: down as any, audiences: { google: [], apple: [] }, rules: { inactiveDays: 400 }, now: () => s.clock.t });
  const before = JSON.stringify([...s.store.records("")]);
  const d = fresh();
  const r = await t.handle(signedReq(d, "/p/team/create", { team: rid(), add: addOf(fresh(), d.pub, s.clock.t), nameHash: sha("q"), ...secretFields() }, s.clock.t));
  assert.deepEqual([r.status, await r.json()], [503, { error: "window_unavailable" }]);
  assert.equal(JSON.stringify([...s.store.records("")]), before);
  void rep;
});

// ---- ending (contract 1.64 addendum: team/delete, the last member's leave, inactivity, counters)

const leftovers = (s: S) => JSON.stringify([...s.store.records("")]);

test("team/delete: only the representative; one write removes the team, every member and entry, invites, notes, counters and the wrapped keys; event team-deleted", async () => {
  const s = setup();
  const { rep, bob, carol, inv } = await team3(s);
  await recoverPlan(s, inv, bob); // a note and counters
  await qrOf(s, inv);
  const other = await create(s, "zoe"); // another team must survive
  assert.equal((await s.call(bob.d, "team/delete", {})).body.error, "not_allowed");
  const r = await s.call(rep.d, "team/delete", {});
  assert.deepEqual(r.body, { deleted: true });
  const ev = s.events.at(-1) as any;
  assert.equal(ev.type, "team-deleted"); assert.equal(ev.team, rep.team);
  assert.ok([rep.d.pub, rep.R.pub, bob.d.pub, bob.R.pub, carol.d.pub, carol.R.pub].every((k) => ev.keys.includes(k)), "the keys to close are named");
  for (const m of [rep, bob, carol]) { assert.equal(await s.store.keyhole(m.d.pub), undefined); assert.equal(await s.store.keyhole(m.R.pub), undefined); assert.equal(s.store.record("member:" + m.entry), undefined); }
  const dump = leftovers(s);
  for (const needle of [rep.team, inv.secret, sha("bob"), sha("alice"), bob.entry]) assert.ok(!dump.includes(needle), "nothing of the deleted team is left: " + needle.slice(0, 6));
  assert.ok(dump.includes(other.team), "another team is untouched");
  await assert.rejects(s.teams.seal(rep.team, "x", new Uint8Array([1])), (e: any) => e.code === "not_member");
  assert.equal((await s.call(rep.d, "team/me")).body.error, "not_signed_in");
});

test("the last member's leave ends the team; with other members the representative still hands over first", async () => {
  const s = setup();
  const rep = await create(s);
  await pay(s, rep);
  const inv = await makeInvite(s, rep);
  const bob = await joinAs(s, inv, "bob");
  assert.equal((await s.call(rep.d, "team/leave", {})).body.error, "last_representative");
  assert.equal((await s.call(bob.d, "team/leave", {})).status, 200);
  const r = await s.call(rep.d, "team/leave", {});
  assert.deepEqual(r.body, { deleted: true });
  assert.equal(s.events.at(-1)?.type, "team-deleted");
  assert.equal(JSON.parse(leftovers(s)).filter(([k]: [string]) => k.startsWith("team:") || k.startsWith("member:") || k.startsWith("invite:") || k.startsWith("name:")).length, 0);
});

test("inactiveDays is required; sweep deletes a team with no signed team request for longer, and activity (day precision) keeps it", async () => {
  assert.throws(() => createTeams({ appId: APP, origin: ORIGIN, store: new MemoryTeamStore(), keyholes: createKeyholes({ appId: APP, origin: ORIGIN, store: new MemoryTeamStore() }), window: keyWindow({ keys: { k: new Uint8Array(32) }, current: "k" }), audiences: { google: [], apple: [] } } as any), /inactiveDays/);
  assert.throws(() => createTeams({ appId: APP, origin: ORIGIN, store: new MemoryTeamStore(), keyholes: createKeyholes({ appId: APP, origin: ORIGIN, store: new MemoryTeamStore() }), window: keyWindow({ keys: { k: new Uint8Array(32) }, current: "k" }), audiences: { google: [], apple: [] }, rules: {} } as any), /inactiveDays/);
  const s = setup({ inactiveDays: 30 });
  const a = await create(s, "alice");
  const b = await create(s, "barbara");
  assert.equal((s.store.record("team:" + a.team) as any).lastActive % 86_400_000, 0, "day precision");
  s.clock.t += 20 * 86_400_000;
  assert.equal((await s.call(a.d, "team/me")).status, 200); // alice's team is active
  s.clock.t += 20 * 86_400_000; // barbara's team has been silent 40 days, alice's 20
  const out = await s.teams.sweep();
  assert.equal(out.deleted, 1);
  assert.equal(s.store.record("team:" + b.team), undefined);
  assert.ok(s.store.record("team:" + a.team));
  assert.equal(s.events.at(-1)?.type, "team-deleted");
  // activity within the same day writes nothing more
  await s.call(a.d, "team/me"); // the first call of a new day writes lastActive
  const before = JSON.stringify(s.store.record("team:" + a.team));
  await s.call(a.d, "team/me");
  assert.equal(JSON.stringify(s.store.record("team:" + a.team)), before);
});

test("sweep keeps a team that is still writable, and deletes it only when the date has been past longer than inactiveDays and nobody has opened it (12.4)", async () => {
  const D = 86_400_000;
  // until in the future, nobody opened it for longer than inactiveDays: kept, and its due rotation still runs
  const a = setup({ inactiveDays: 30 });
  const ra = await create(a, "alice");
  await pay(a, ra, 200);
  a.clock.t += 100 * D;
  assert.deepEqual(await a.teams.sweep(), { rotated: 1, executed: 0, dropped: 0, deleted: 0 });
  assert.ok(a.store.record("team:" + ra.team));
  // until passed by less than inactiveDays: kept; by more, with no later request: deleted
  const b = setup({ inactiveDays: 30 });
  const rb = await create(b, "bob");
  const until = await pay(b, rb, 31);
  b.clock.t = until + 29 * D;
  assert.equal((await b.teams.sweep()).deleted, 0, "29 days past the date");
  b.clock.t = until + 30 * D;
  assert.equal((await b.teams.sweep()).deleted, 0, "exactly inactiveDays is not more");
  b.clock.t = until + 31 * D;
  assert.equal((await b.teams.sweep()).deleted, 1);
  assert.equal(b.store.record("team:" + rb.team), undefined);
  assert.equal(b.events.at(-1)?.type, "team-deleted");
  // a request after the date counts: the lastActive rule keeps it
  const c = setup({ inactiveDays: 30 });
  const rc = await create(c, "carol");
  const uc = await pay(c, rc, 31);
  c.clock.t = uc + 40 * D;
  await c.call(rc.d, "team/me"); // lastActive = today
  c.clock.t += 20 * D;
  assert.equal((await c.teams.sweep()).deleted, 0);
  // no until at all: the lastActive rule alone
  const e = setup({ inactiveDays: 30 });
  const re = await create(e, "erin");
  e.clock.t += 31 * D;
  assert.equal((await e.teams.sweep()).deleted, 1);
  assert.equal(e.store.record("team:" + re.team), undefined);
});

test("sweep treats a migration date like a store date", async () => {
  const D = 86_400_000;
  const s = setup({ inactiveDays: 30 });
  const nh = (n: string) => s.teams.nameHash(rid(), n); // any team id gives the same shape; the hash is only a record key here
  const mk = async (name: string, days: number) => s.teams.migrate({ members: [{ nameHash: await nh(name), role: "representative" }], writableUntil: s.clock.t + days * D });
  const kept = await mk("kept", 300), gone = await mk("gone", 30);
  s.clock.t += 60 * D; // gone: date passed 30 days (not more), kept: date still ahead, nobody opened either
  assert.equal((await s.teams.sweep()).deleted, 0);
  s.clock.t += 1 * D;
  assert.equal((await s.teams.sweep()).deleted, 1);
  assert.ok(s.store.record("team:" + kept.team));
  assert.equal(s.store.record("team:" + gone.team), undefined);
});

test("counters live at most 24 hours after the last attempt, and a lock still running keeps its counter", async () => {
  const s = setup();
  const { inv, bob } = await team3(s);
  const bad = async () => { const q = (await qrOf(s, inv)).body.q; return s.call(fresh(), "team/recover", { team: inv.team, q, nameHash: sha("bob"), kauth: rid(32) }); };
  for (let i = 0; i < 5; i++) await bad();
  assert.ok(s.store.records("rate").length > 0);
  s.clock.t += 3_600_000;
  await s.teams.sweep();
  assert.ok(s.store.records("rate:").length > 0, "the lock (15 minutes) has ended but the counter is under 24 hours old");
  s.clock.t += 24 * 3_600_000;
  const out = await s.teams.sweep();
  assert.ok(out.dropped > 0);
  assert.equal(s.store.records("rate").length, 0);
  assert.equal(s.store.records("q:").length, 0, "the q records are gone with their 10 minutes");
  void bob;
});

test("a counter written while sweep() drops the old ones is not lost", async () => {
  for (const route of ["recover", "qr"] as const) {
    const s = setup();
    const { inv } = await team3(s);
    const prepare = async () => {
      if (route === "qr") return () => qrOf(s, inv);
      const q = (await qrOf(s, inv)).body.q;
      return () => s.call(fresh(), "team/recover", { team: inv.team, q, nameHash: sha("bob"), kauth: rid(32) });
    };
    const prefix = route === "qr" ? "rateinv:" : "rate:";
    await (await prepare())();
    s.clock.t += 25 * 3_600_000; // the counter is now old
    const attempt = await prepare();
    const records = s.store.records.bind(s.store);
    let during: ReturnType<typeof attempt> | undefined;
    s.store.records = ((p: string) => {
      const found = records(p);
      if (p !== "rate" || during) return found;
      during = attempt(); // arrives between sweep's read and its removal
      return new Promise((done) => setTimeout(() => done(found), 100));
    }) as typeof s.store.records;
    await s.teams.sweep();
    assert.equal((await during!).status, route === "qr" ? 200 : 403);
    assert.equal(records(prefix).length, 1, route);
  }
});

test("nothing is logged: a whole life of a team writes nothing to the console", async () => {
  const seen: string[] = [];
  const names = ["log", "info", "warn", "error", "debug", "trace"] as const;
  const saved = names.map((n) => console[n]);
  for (const n of names) (console as any)[n] = (...a: unknown[]) => { seen.push(n + ":" + a.join(" ")); };
  try {
    const s = setup();
    const { rep, bob, inv } = await team3(s);
    await recoverPlan(s, inv, bob, rid(32)); // a refusal too
    await s.call(rep.d, "team/delete", {});
  } finally { names.forEach((n, i) => { (console as any)[n] = saved[i]; }); }
  assert.deepEqual(seen, []);
});

test("vectors/team: the server's lbd1 record and window blob open, the add and until signatures verify, the until text is the one the server builds", async () => {
  const V = JSON.parse(readFileSync(new URL("../../../vectors/team/cases.json", import.meta.url), "utf8"));
  const rec = Buffer.from(V.lbd1.record, "base64url");
  assert.equal(rec.subarray(0, 4).toString(), "lbd1"); assert.equal(rec.readUInt32BE(4), V.lbd1.n);
  assert.equal(Buffer.from(await aeadOpen(Buffer.from(V.lbd1.dk, "base64url"), V.lbd1.aad, rec.subarray(8))).toString(), V.lbd1.plain);
  const w = keyWindow({ keys: { [V.window.keyName]: Buffer.from(V.window.key, "base64url") }, current: V.window.keyName });
  assert.deepEqual(Buffer.from(await w.unwrap(V.window.keyName, Buffer.from(V.window.blob, "base64url"), V.window.aad)).toString("base64url"), V.window.data);
  assert.ok(await verifies(V.add.signer, V.add.text, V.add.s), "the add signed by R");
  assert.equal(V.add.text, ["lbk1", "add", V.appId, V.add.key, V.add.role, String(V.add.issued), V.add.signer].join("\n"));
  assert.equal(V.until.text, ["lbk1", "until", V.appId, V.until.team, String(V.until.until), String(V.until.issued), V.until.signer].join("\n"));
  assert.ok(await verifies(V.until.signer, V.until.text, V.until.s), "the until statement");
  assert.ok(!(await verifies(V.until.signer, V.until.text + "x", V.until.s)));
  for (const t of V.tokenNonces) assert.equal(sha(`lbt1|${t.op}|${t.q}|${t.D}`), t.nonce, t.op);
});

// ---- 12.9 migration entry (0.27.2)

const DAYS = 86_400_000;
async function migrated(s: S, names: [string, "representative" | "administrator" | "member"][] = [["alice", "representative"], ["bob", "member"], ["carol", "administrator"]], days = 30) {
  const team = rid();
  const members = await Promise.all(names.map(async ([n, role]) => ({ nameHash: await s.teams.nameHash(team, n), role })));
  const out = await s.teams.migrate({ team, members, writableUntil: s.clock.t + days * DAYS });
  const ids = new Map(out.members.map((m, i) => [names[i]![0], m.member]));
  return { team, ids, out };
}
async function claimAs(s: S, team: string, name: string, o: { ticket?: string; kind?: "password" | "google"; sub?: string; nameHash?: string } = {}) {
  const ticket = o.ticket ?? (await s.teams.claimTicket(team, await s.teams.nameHash(team, name)));
  const d = fresh(), R = fresh(), v = rid(32), rblob = rid(60);
  const base = { team, ticket, nameHash: o.nameHash ?? (await s.teams.nameHash(team, name)), add: addOf(R, d.pub, s.clock.t), v, rblob };
  const body = o.kind === "google" ? { ...base, kind: "google", token: token({ nonce: sha(`lbt1|claim|${ticket}|${d.pub}`), sub: o.sub ?? "sub-1" }) } : { ...base, kind: "password", kauth: rid(32) };
  const r = await s.call(d, "team/claim", body);
  return { d, R, ticket, r, v };
}

test("teams.nameHash is the hash the devices make (the vectors' names), and a name that does not normalise is name_invalid", async () => {
  const V = JSON.parse(readFileSync(new URL("../../../vectors/team/cases.json", import.meta.url), "utf8"));
  const s = setup();
  for (const n of V.names) {
    if (n.nameHash === null) await assert.rejects(s.teams.nameHash(V.team, n.input), (e: any) => e.code === "name_invalid", JSON.stringify(n.input));
    else assert.equal(await s.teams.nameHash(V.team, n.input), n.nameHash, JSON.stringify(n.input));
  }
});

test("migrate: the team and its unclaimed members in one write, one representative, the migration date; bad inputs are refused", async () => {
  const s = setup();
  const { team, ids } = await migrated(s);
  assert.equal(s.events.at(-1)?.type, "team-created");
  const rep = s.store.record("member:" + ids.get("alice")) as any;
  assert.equal(rep.claimed, false); assert.equal(rep.role, "representative"); assert.equal(rep.secret, undefined);
  assert.deepEqual((s.store.record("team:" + team) as any).until, { until: s.clock.t + 30 * DAYS, source: "migration" });
  assert.equal(s.store.keys(ids.get("alice")!).length, 0, "no keys");
  const nh = async (n: string) => s.teams.nameHash(team, n);
  const bad = async (o: any) => (await s.teams.migrate(o).then(() => "ok", (e: any) => e.code));
  const until = s.clock.t + 30 * DAYS;
  assert.equal(await bad({ members: [{ nameHash: await nh("a"), role: "member" }], writableUntil: until }), "bad_request", "no representative");
  assert.equal(await bad({ members: [{ nameHash: await nh("a"), role: "representative" }, { nameHash: await nh("b"), role: "representative" }], writableUntil: until }), "bad_request", "two");
  assert.equal(await bad({ members: [{ nameHash: await nh("a"), role: "representative" }, { nameHash: await nh("a"), role: "member" }], writableUntil: until }), "bad_request", "one name twice");
  assert.equal(await bad({ members: [{ nameHash: "x", role: "representative" }], writableUntil: until }), "bad_request");
  assert.equal(await bad({ members: [{ nameHash: await nh("a"), role: "representative" }], writableUntil: s.clock.t - 1 }), "until_invalid");
  assert.equal(await bad({ team, members: [{ nameHash: await nh("a"), role: "representative" }], writableUntil: until }), "bad_request", "the team exists");
  assert.equal(await bad({ team: rid(), members: [{ nameHash: await nh("a"), role: "representative" }], writableUntil: until }), "ok");
});

test("unclaimed members count for names, answer like unknown names at recovery, appear in team/me for administrators, are removable and have no data key", async () => {
  const s = setup();
  const { team, ids } = await migrated(s);
  // a name taken by an unclaimed member cannot be joined with
  const rep = await claimAs(s, team, "alice");
  assert.equal(rep.r.status, 200, JSON.stringify(rep.r.body));
  await s.call(rep.d, "team/until", untilStatement(rep.d, team, s.clock.t + 40 * DAYS, s.clock.t));
  const inv = (await s.call(rep.d, "team/invite", {})).body as any;
  const q = (await s.unsigned("team/qr", { team, invite: inv.secret })).body.q;
  const join = await s.call(fresh(), "team/join", { team, q, add: addOf(fresh(), "x", s.clock.t), nameHash: await s.teams.nameHash(team, "bob"), ...secretFields() });
  assert.equal(join.body.error, "name_taken");
  // recovery: bob is unclaimed: begin answers like an unknown name, recover fails
  const q2 = (await s.unsigned("team/qr", { team, invite: inv.secret })).body.q, dd = fresh();
  const nhBob = await s.teams.nameHash(team, "bob");
  assert.equal((await s.call(dd, "team/recover/begin", { team, q: q2, nameHash: nhBob })).body.kind, "password");
  assert.equal((await s.call(dd, "team/recover", { team, q: q2, nameHash: nhBob, kauth: rid(32) })).body.error, "recover_failed");
  // team/me for the representative lists the members with claimed and role, no keys
  const me = (await s.call(rep.d, "team/me")).body;
  assert.deepEqual(me.members.map((m: any) => [m.member === ids.get("bob") ? "bob" : m.member === ids.get("alice") ? "alice" : "carol", m.role, m.claimed]).sort(), [["alice", "representative", true], ["bob", "member", false], ["carol", "administrator", false]]);
  // the role of representative cannot go to an unclaimed member
  assert.equal((await s.call(rep.d, "team/role", { member: ids.get("carol"), role: "representative" })).body.error, "not_allowed");
  // an administrator removes an unclaimed member like any member: the representative here
  assert.equal((await s.call(rep.d, "team/remove", { member: ids.get("bob") })).status, 200);
  assert.equal(s.store.record("member:" + ids.get("bob")), undefined);
  assert.equal(s.store.record(`name:${team}:${nhBob}`), undefined);
  assert.equal((await s.teams.claimTicket(team, nhBob).catch((e: any) => e.code)), "not_member");
});

test("claim: by password and by provider token: the pre-registered member gets its entry (the migration member id), keys, a wrapped secret; member-claimed; the ticket is spent", async () => {
  const s = setup();
  const { team, ids } = await migrated(s);
  const a = await claimAs(s, team, "alice");
  assert.equal(a.r.status, 200, JSON.stringify(a.r.body));
  assert.deepEqual(a.r.body, { team, entry: ids.get("alice"), role: "representative" });
  assert.deepEqual(await s.store.keyhole(a.R.pub), { entry: ids.get("alice"), role: "parent" });
  assert.deepEqual(await s.store.keyhole(a.d.pub), { entry: ids.get("alice"), role: "child" });
  assert.equal(s.events.at(-1)?.type, "member-claimed");
  assert.equal(s.store.records("ticket:").length, 0, "the ticket record is gone");
  const dump = JSON.stringify([...s.store.records("")]);
  assert.ok(!dump.includes("alice") && !dump.includes("sub-1"), "no name and no subject kept");
  assert.equal((await s.call(a.d, "team/me")).body.role, "representative");
  // the same ticket again is refused; the claimed member gets no new ticket
  assert.equal((await claimAs(s, team, "alice", { ticket: a.ticket })).r.body.error, "ticket_invalid");
  await assert.rejects(s.teams.claimTicket(team, await s.teams.nameHash(team, "alice")), (e: any) => e.code === "already_claimed");
  // a provider claim: the nonce is bound to the ticket and the new key
  const g = await claimAs(s, team, "bob", { kind: "google", sub: "sub-bob" });
  assert.equal(g.r.status, 200, JSON.stringify(g.r.body));
  const bad = await claimAs(s, team, "carol", { kind: "google" });
  assert.equal(bad.r.status, 200);
});

test("claim refusals: an expired ticket, another member's ticket, an unknown or other team's ticket, a bad add, a bad proof, a key already in an entry, and the ticket attempts are counted", async () => {
  const s = setup();
  const { team } = await migrated(s);
  const nhA = await s.teams.nameHash(team, "alice"), nhB = await s.teams.nameHash(team, "bob");
  // another member's ticket: bob's ticket with alice's name hash
  const tb = await s.teams.claimTicket(team, nhB);
  assert.equal((await claimAs(s, team, "alice", { ticket: tb })).r.body.error, "ticket_invalid");
  // expired
  const te = await s.teams.claimTicket(team, nhA);
  s.clock.t += 600_001;
  assert.equal((await claimAs(s, team, "alice", { ticket: te })).r.body.error, "ticket_invalid");
  // unknown ticket, unknown team
  assert.equal((await claimAs(s, team, "alice", { ticket: rid() })).r.body.error, "ticket_invalid");
  assert.equal((await claimAs(s, rid(), "alice", { ticket: rid() })).r.body.error, "ticket_invalid");
  // a bad add, a bad proof: the ticket stays usable (nothing was claimed)
  const t1 = await s.teams.claimTicket(team, nhA);
  const d = fresh();
  assert.equal((await s.call(d, "team/claim", { team, ticket: t1, nameHash: nhA, add: addOf(fresh(), fresh().pub, s.clock.t), ...secretFields() })).body.error, "add_not_yours");
  assert.equal((await s.call(d, "team/claim", { team, ticket: t1, nameHash: nhA, add: addOf(fresh(), d.pub, s.clock.t), kind: "google", v: rid(32), rblob: rid(60), token: token({ nonce: "wrong" }) })).body.error, "token_invalid");
  assert.equal((await claimAs(s, team, "alice", { ticket: t1 })).r.status, 200, "the same ticket still works after refusals that claimed nothing");
  // a key already in an entry cannot claim a second member
  const first = await claimAs(s, team, "carol");
  assert.equal(first.r.status, 200);
  const t2 = await s.teams.claimTicket(team, nhB);
  assert.equal((await s.call(first.d, "team/claim", { team, ticket: t2, nameHash: nhB, add: addOf(fresh(), first.d.pub, s.clock.t), ...secretFields() })).body.error, "already_in_entry");
  // 30 attempts per ticket
  const t3 = await s.teams.claimTicket(team, nhB);
  let last = "";
  for (let i = 0; i < 31; i++) last = (await s.call(fresh(), "team/claim", { team, ticket: t3, nameHash: nhB, add: addOf(fresh(), "x", s.clock.t), ...secretFields() })).body.error;
  assert.equal(last, "too_many_attempts");
});

test("the migration date: verify answers it, a later store date written by the claimed representative replaces it, and after it passes the team is read-only", async () => {
  const s = setup();
  const { team } = await migrated(s, [["alice", "representative"], ["bob", "member"]], 30);
  const a = await claimAs(s, team, "alice");
  const mig = s.clock.t + 30 * DAYS;
  const v = await s.teams.verify(signedReq(a.d, "/p/own", {}, s.clock.t));
  assert.equal(v.writableUntil, mig); assert.equal(v.writable, true);
  const me = (await s.call(a.d, "team/me")).body;
  assert.deepEqual(me.until, { until: mig, source: "migration" });
  // a lower store date does not replace it; a later one does
  assert.equal((await s.call(a.d, "team/until", untilStatement(a.d, team, mig - DAYS, s.clock.t))).body.until, mig);
  const later = mig + 20 * DAYS;
  assert.equal((await s.call(a.d, "team/until", untilStatement(a.d, team, later, s.clock.t))).body.until, later);
  assert.equal((await s.call(a.d, "team/me")).body.until.signer, a.d.pub, "now a signed statement");
  // without any store date the migration date is the only one, and after it passes the team is read-only
  const s2 = setup();
  const m2 = await migrated(s2, [["alice", "representative"]], 30);
  const a2 = await claimAs(s2, m2.team, "alice");
  s2.clock.t += 31 * DAYS;
  assert.equal((await s2.call(a2.d, "team/me")).body.writable, false);
});

test("a ticket used by two claims at once is spent once", async () => {
  const s = setup();
  const { team } = await migrated(s, [["alice", "representative"], ["bob", "member"]]);
  const ticket = await s.teams.claimTicket(team, await s.teams.nameHash(team, "bob"));
  const [x, y] = await Promise.all([claimAs(s, team, "bob", { ticket }), claimAs(s, team, "bob", { ticket })]);
  assert.deepEqual([x.r.status, y.r.status].sort(), [200, 403].sort(), JSON.stringify([x.r.body, y.r.body]));
});

test("a registered team child authorizes only its own current membership and a fresh replacement key", async () => {
  const s = setup();
  const { rep, bob, inv } = await team3(s);
  const issued = await s.call(bob.d, "team/recover/authorize", { team: bob.team, key: bob.d.pub });
  assert.equal(issued.body.error, "already_in_entry");
  const next = fresh(), other = fresh();
  assert.equal((await s.call(bob.R, "team/recover/authorize", { team: bob.team, key: next.pub })).body.error, "not_allowed");

  const { replacement } = (await s.call(bob.d, "team/recover/authorize", { team: bob.team, key: next.pub })).body;
  const recovery = { team: bob.team, nameHash: sha(bob.name), replacement };
  assert.equal((await s.call(other, "team/recover/begin", recovery)).body.error, "replacement_invalid");
  assert.equal((await s.call(next, "team/recover/begin", { ...recovery, nameHash: sha(rep.name) })).body.error, "replacement_invalid");
  assert.equal((await s.call(next, "team/join", { ...recovery, q: replacement })).body.error, "qr_expired");
  const newTeam = await create(s, "other");
  assert.equal((await s.call(next, "team/recover/begin", { ...recovery, team: newTeam.team })).body.error, "replacement_invalid");
  assert.equal((await s.call(bob.d, "team/recover/authorize", { team: newTeam.team, key: next.pub })).body.error, "not_member");

  assert.equal((await s.call(rep.d, "team/invite/revoke", { id: inv.id })).status, 200);
  assert.deepEqual((await s.call(next, "team/recover/begin", recovery)).body, { kind: "password", v: bob.v });
  assert.equal((await s.call(next, "team/recover", { ...recovery, kauth: rid(32) })).body.error, "recover_failed");
  const proof = { ...recovery, kauth: bob.kauth };
  const concurrent = await Promise.all([s.call(next, "team/recover", proof), s.call(next, "team/recover", proof)]);
  assert.deepEqual(concurrent.map((result) => result.status).sort(), [200, 403]);
  const success = concurrent.find((result) => result.status === 200)!;
  assert.deepEqual(success.body, { entry: bob.entry, rpub: bob.R.pub, rblob: bob.rblob });
  assert.equal((await s.call(next, "team/recover", proof)).body.error, "replacement_invalid");
  assert.equal((await s.call(next, "keys/accept", { add: addOf(bob.R, next.pub, s.clock.t) })).status, 200);
  for (const d of [bob.d, next]) {
    const { entry, role } = (await s.call(d, "team/me")).body;
    assert.deepEqual({ entry, role }, { entry: bob.entry, role: "member" });
  }
});

test("expired team replacement references and references whose sponsor no longer belongs cannot recover", async () => {
  const s = setup();
  const rep = await create(s);
  const next = fresh();
  const sponsor = async () => (await s.call(rep.d, "team/recover/authorize", { team: rep.team, key: next.pub })).body.replacement;
  const body = { team: rep.team, nameHash: sha(rep.name), replacement: await sponsor() };
  s.clock.t += 600_000;
  assert.equal((await s.call(next, "team/recover/begin", body)).body.error, "replacement_invalid");
  await s.teams.sweep();
  assert.equal(s.store.records("replacement:").length, 0);
  body.replacement = await sponsor();
  assert.equal((await s.call(next, "team/recover/begin", body)).status, 200);
  await s.call(rep.d, "keys/leave");
  assert.equal((await s.call(next, "team/recover", { ...body, kauth: rep.kauth })).body.error, "replacement_invalid");
  assert.equal(s.store.keyhole(next.pub), undefined);
});

test("the lost-device removal deadline is measured from the recovery note", async () => {
  const s = setup();
  const { bob, inv } = await team3(s);
  const recoveryAt = s.clock.t;
  const recovering = await recoverPlan(s, inv, bob);
  assert.equal((await s.call(recovering.d, "keys/accept", { add: addOf(bob.R, recovering.d.pub, s.clock.t) })).status, 200);
  const hour = 3_600_000;
  s.clock.t = recoveryAt + 10 * hour;
  const { body } = await s.call(bob.R, "keys/others");
  assert.deepEqual(body, { removed: 0, pending: true, executeAt: recoveryAt + 72 * hour });
  s.clock.t = recoveryAt + 71 * hour;
  assert.equal((await s.call(bob.d, "team/me")).status, 200);
  s.clock.t = recoveryAt + 72 * hour;
  assert.equal((await s.call(bob.d, "team/me")).body.error, "not_signed_in");
  assert.equal((await s.call(recovering.d, "team/me")).status, 200);
});

test("the verified team caller and replay check are shared across header representations", async () => {
  const s = setup();
  const { bob, inv } = await team3(s);
  const recovering = await recoverPlan(s, inv, bob);
  assert.equal((await s.call(recovering.d, "keys/accept", { add: addOf(bob.R, recovering.d.pub, s.clock.t) })).status, 200);

  const representations = [
    (value: string) => new Headers({ "Login-Billing-Key": value }),
    (value: string) => ({ "Login-Billing-Key": value }),
    (value: string) => ({ "LOGIN-BILLING-KEY": [value] }),
  ];
  const invoke = async (d: Dev, route: string, wrap: (value: string) => KeyholeRequest["headers"]) => {
    const request = signedReq(d, "/p/" + route, {}, s.clock.t);
    const value = (request.headers as Record<string, string>)["Login-Billing-Key"]!;
    const shaped = { ...request, headers: wrap(value) };
    const first = await s.teams.handle(shaped);
    const retry = await s.teams.handle(shaped);
    assert.equal((await retry.json()).error, "key_replayed");
    return { status: first.status, body: await first.json() };
  };
  const { entry } = (await s.call(fresh(), "keys/start", { role: "parent" })).body;
  assert.equal(typeof entry, "string");
  for (const wrap of representations) {
    assert.deepEqual(await invoke(bob.d, "keys/recover", wrap), { status: 403, body: { error: "team_entry" } });
    assert.deepEqual(await invoke(bob.R, "keys/others", wrap), {
      status: 200, body: { removed: 0, pending: true, executeAt: s.clock.t + 72 * 3_600_000 },
    });
    const current = await invoke(bob.d, "keys/me", wrap);
    assert.deepEqual(current, { status: 200, body: { entry: bob.entry, role: "child" } });
  }
});

test("a failed sponsored recovery write preserves the reference for a new signed retry", async () => {
  const s = setup();
  const member = await create(s);
  const replacement = fresh();
  const authorized = await s.call(member.d, "team/recover/authorize", { team: member.team, key: replacement.pub });
  const body = { team: member.team, nameHash: sha(member.name), replacement: authorized.body.replacement, kauth: member.kauth };
  const write = s.store.write.bind(s.store);
  let injected = false;
  s.store.write = (ops) => {
    if (!injected && ops.remove?.some((id) => id.startsWith("replacement:"))) {
      injected = true;
      assert.equal(ops.put?.length, 1);
      throw new Error("test write failure before commit");
    }
    write(ops);
  };
  assert.equal((await s.call(replacement, "team/recover", body)).status, 500);
  assert.equal(injected, true);
  assert.equal(s.store.records("note:").length, 0);
  assert.equal(s.store.records("replacement:").length, 1);
  assert.equal((await s.call(replacement, "team/recover", body)).body.entry, member.entry);
  assert.equal(s.store.records("note:").length, 1);
  assert.equal(s.store.records("replacement:").length, 0);
  assert.equal((await s.call(replacement, "team/recover", body)).body.error, "replacement_invalid");
});

for (const ending of ["team/remove", "team/leave", "team/delete"] as const) {
  for (const acceptFirst of [false, true]) {
    test(`${ending} and a recovered device accept in ${acceptFirst ? "accept-first" : "removal-first"} order`, async () => {
      const s = setup();
      const { rep, bob, inv } = await team3(s);
      const replacement = await recoverPlan(s, inv, bob);
      const add = { add: addOf(bob.R, replacement.d.pub, s.clock.t) };
      const accept = () => s.call(replacement.d, "keys/accept", add);
      const remove = () => s.call(ending === "team/leave" ? bob.d : rep.d, ending, { member: bob.entry });

      // Pause the first write after its decision, before any of it reaches storage.
      const write = s.store.write.bind(s.store);
      let pauseWrite!: () => void;
      let resumeWrite!: () => void;
      let laterWrite!: () => void;
      const paused = new Promise<void>((resolve) => { pauseWrite = resolve; });
      const resume = new Promise<void>((resolve) => { resumeWrite = resolve; });
      const nextWrite = new Promise<void>((resolve) => { laterWrite = resolve; });
      let held = false;
      s.store.write = async (ops) => {
        const adding = ops.set.some(([key]) => key === replacement.d.pub);
        const removing = ops.delete.includes(bob.d.pub);
        if (!held && (acceptFirst ? adding : removing)) {
          held = true;
          pauseWrite();
          await resume;
        } else if (adding || removing) {
          laterWrite();
        }
        write(ops);
      };
      const first = acceptFirst ? accept() : remove();
      await paused;
      const second = acceptFirst ? remove() : accept();
      try {
        // The queued operation cannot write while the first holds the store decision.
        const early = await Promise.race([nextWrite.then(() => true), new Promise<false>((resolve) => setTimeout(() => resolve(false), 25))]);
        assert.equal(early, false);
      } finally {
        resumeWrite();
        await Promise.all([first, second]);
      }
      const accepted = await (acceptFirst ? first : second);
      assert.equal(accepted.status, acceptFirst ? 200 : 403, JSON.stringify(accepted.body));
      assert.equal((await (acceptFirst ? second : first)).status, 200);
      assert.deepEqual(s.store.keys(bob.entry), []);
      assert.equal(s.store.record("member:" + bob.entry), undefined);
      assert.equal(s.store.record(`name:${bob.team}:${sha(bob.name)}`), undefined);
      assert.deepEqual(s.store.records(`note:${bob.team}:${bob.entry}:`), []);
      assert.equal(!!s.store.record("team:" + bob.team), ending !== "team/delete");
      const event = s.events.find((e) => e.type === (ending === "team/delete" ? "team-deleted" : ending === "team/leave" ? "member-left" : "member-removed"));
      assert.equal(event && "keys" in event && event.keys.includes(replacement.d.pub), acceptFirst);
    });
  }
}


// ---- SEC-150: keys/accept on a team entry admits only a key an open recovery named, once

test("SEC-150: R's signature alone admits no key; a recovery's key is admitted once; a key an open recovery admitted is not an older key of the next one", async () => {
  const s = setup();
  const { bob, inv } = await team3(s);
  const old = fresh();
  addOlder(s, bob, old);
  const one = await recoverPlan(s, inv, bob);
  assert.equal((await s.call(one.d, "keys/accept", { add: addOf(bob.R, one.d.pub, s.clock.t) })).status, 200);
  // a second key signed by the recovered R, named by no recovery, is refused and never becomes a keyhole
  const d2 = fresh();
  assert.equal((await s.call(d2, "keys/accept", { add: addOf(bob.R, d2.pub, s.clock.t) })).body.error, "team_entry");
  assert.equal(await s.store.keyhole(d2.pub), undefined);
  // the named key is spent: once its keyhole is gone the same recovery cannot admit it again
  s.store.write({ set: [], delete: [one.d.pub] });
  assert.equal((await s.call(one.d, "keys/accept", { add: addOf(bob.R, one.d.pub, s.clock.t + 1) })).body.error, "team_entry");
  s.store.write({ set: [[one.d.pub, { entry: bob.entry, role: "child" }]], delete: [] });
  // a second recovery (a later moment: a note is named by its time): the first one's key is no older key of it (it could cancel, or ride past the 72 h hold, if it were)
  s.clock.t += 60_000;
  const two = await recoverPlan(s, inv, bob);
  assert.equal(two.rec.status, 200, JSON.stringify(two.rec.body));
  const note2 = s.store.records("note:").map(([, n]) => n as { newKey: string; olderKeys: string[] }).find((n) => n.newKey === two.d.pub)!;
  assert.ok(note2.olderKeys.includes(old.pub) && note2.olderKeys.includes(bob.d.pub), "the devices that were there before are older keys");
  assert.ok(!note2.olderKeys.includes(one.d.pub), "the recovery-admitted key is not");
  assert.equal((await s.call(two.d, "keys/accept", { add: addOf(bob.R, two.d.pub, s.clock.t) })).status, 200);
  const R2 = fresh();
  const cancel = (d: Dev) => ({ add: addOf(R2, d.pub, s.clock.t), ...secretFields() });
  assert.equal((await s.call(one.d, "team/cancel-recovery", cancel(one.d))).body.error, "not_allowed", "the first recovery's key cannot cancel");
  assert.equal((await s.call(one.d, "keys/others", {})).status === 200, false, "nor remove the older devices with the recovered R's help");
  const c = await s.call(old, "team/cancel-recovery", cancel(old));
  assert.equal(c.status, 200, JSON.stringify(c.body));
  assert.equal(await s.store.keyhole(one.d.pub), undefined);
  assert.equal(await s.store.keyhole(two.d.pub), undefined);
  assert.ok(await s.store.keyhole(old.pub) && await s.store.keyhole(bob.d.pub), "the older devices stay");
});

test("SEC-150: a retry after a refused add still admits the recovery's key (the note is spent only by a success)", async () => {
  const s = setup();
  const { bob, inv } = await team3(s);
  const re = await recoverPlan(s, inv, bob);
  assert.equal((await s.call(re.d, "keys/accept", { add: addOf(bob.R, re.d.pub, s.clock.t - 3_600_000) })).body.error, "time_off");
  assert.equal((await s.call(re.d, "keys/accept", { add: addOf(bob.R, re.d.pub, s.clock.t) })).status, 200);
});

// ---- SEC-151: one queue for the team's records, and the quota after the q

test("SEC-151: a removed member never receives the key the removal rotates to", async () => {
  for (const removalFirst of [true, false]) {
    const s = setup();
    const { rep, bob } = await team3(s);
    const removing = () => s.call(rep.d, "team/remove", { member: bob.entry });
    const asking = () => s.call(bob.d, "team/key");
    const both = removalFirst ? await Promise.all([removing(), asking()]) : await Promise.all([asking(), removing()]);
    const removed = both[removalFirst ? 0 : 1]!, key = both[removalFirst ? 1 : 0]!;
    assert.equal(removed.status, 200, JSON.stringify(removed.body));
    if (key.status === 200) assert.deepEqual((key.body.keys as { n: number }[]).map((k) => k.n), [1], "only the key that was current before the removal");
    else assert.ok(["not_signed_in", "not_member"].includes(key.body.error), JSON.stringify(key.body));
    assert.equal((await s.call(bob.d, "team/key")).body.error, "not_signed_in");
  }
});

test("SEC-151: a rotation and a change of the representative, the day's touch or the until date never overwrite each other", async () => {
  const s = setup();
  const { rep, bob } = await team3(s);
  s.clock.t += 2 * 86_400_000; // the next team call writes lastActive
  const results = await Promise.all([s.teams.rotate(rep.team), s.call(rep.d, "team/role", { member: bob.entry, role: "representative" }), s.call(bob.d, "team/me")]);
  assert.equal(results[1].status, 200, JSON.stringify(results[1].body));
  const rec = s.store.record("team:" + rep.team) as { rep: string; dk: { current: number; items: unknown[] } };
  assert.equal(rec.rep, bob.entry, "the handover stands");
  assert.equal(rec.dk.current, 2, "the rotation stands");
  assert.equal(rec.dk.items.length, 2);
  const again = await Promise.all([s.teams.rotate(rep.team), s.call(bob.d, "team/until", untilStatement(bob.d, rep.team, s.clock.t + 20 * 86_400_000, s.clock.t))]);
  assert.equal(again[1].status, 200, JSON.stringify(again[1].body));
  const rec2 = s.store.record("team:" + rep.team) as { rep: string; dk: { current: number }; until: { until: number } | null };
  assert.deepEqual([rec2.rep, rec2.dk.current, rec2.until !== null], [bob.entry, 3, true]);
});

test("SEC-151: team/create twice at once with one team id makes one team; a delete racing an invite, until or me is never a 500 and leaves no orphan invite", async () => {
  const s = setup();
  const team = rid();
  const make = (d: Dev, R: Dev) => s.call(d, "team/create", { team, add: addOf(R, d.pub, s.clock.t), nameHash: sha("alice"), ...secretFields() });
  const [d1, R1, d2, R2] = [fresh(), fresh(), fresh(), fresh()];
  const made = await Promise.all([make(d1, R1), make(d2, R2)]);
  assert.deepEqual(made.map((r) => r.status).sort(), [200, 400], JSON.stringify(made.map((r) => r.body)));
  const s2 = setup();
  const rep = await create(s2);
  await pay(s2, rep);
  const out = await Promise.all([s2.call(rep.d, "team/delete", {}), s2.call(rep.d, "team/invite", {}), s2.call(rep.d, "team/me"), s2.call(rep.d, "team/until", untilStatement(rep.d, rep.team, s2.clock.t + 40 * 86_400_000, s2.clock.t))]);
  assert.ok(out.every((r) => r.status !== 500), JSON.stringify(out.map((r) => r.status)));
  assert.equal(out[0].status, 200);
  assert.deepEqual(s2.store.records("invite:"), [], "no orphan invite");
  assert.equal(s2.store.record("team:" + rep.team), undefined);
});

test("SEC-151: a recovery call with no live q does not spend the member's hourly recovery quota", async () => {
  const s = setup();
  const { bob, inv } = await team3(s);
  for (let i = 0; i < 12; i++) {
    const bogus = rid();
    assert.equal((await s.call(fresh(), "team/recover/begin", { team: inv.team, q: bogus, nameHash: sha("bob") })).body.error, "qr_expired");
    assert.equal((await s.call(fresh(), "team/recover", { team: inv.team, q: bogus, nameHash: sha("bob"), kauth: rid(32) })).body.error, "qr_expired");
  }
  assert.deepEqual(s.store.records("rate:"), [], "nothing was counted");
  const ok = await recoverPlan(s, inv, bob);
  assert.equal(ok.begin.status, 200); assert.equal(ok.rec.status, 200, JSON.stringify(ok.rec.body));
});

// ---- t5i S1, S2: what changes while a window call is out is not undone

/** teams over the same store whose window stops at the first call of `op` on an aad with `prefix`, until released. */
function gated(s: S, op: "wrap" | "unwrap", prefix: string, current = "k1", keyCacheSeconds = 0) {
  const win = keyWindow({ keys: s.keys, current });
  let release = () => {}, reach = () => {}, held = false;
  const reached = new Promise<void>((r) => { reach = r; }), gate = new Promise<void>((r) => { release = r; });
  const stop = async (name: string, aad: string) => { if (name === op && !held && aad.startsWith(prefix)) { held = true; reach(); await gate; } };
  const window = { ...win, wrap: async (n: string, d: Uint8Array, a: string) => { await stop("wrap", a); return win.wrap(n, d, a); }, unwrap: async (n: string, b: Uint8Array, a: string) => { await stop("unwrap", a); return win.unwrap(n, b, a); } };
  const teams = createTeams({ appId: APP, origin: ORIGIN, store: s.store, keyholes: s.kh, window, audiences: { google: [], apple: [] }, rules: { inactiveDays: 400, keyCacheSeconds }, now: () => s.clock.t });
  const call = async (d: Dev, route: string, body: unknown = {}) => { const a = await teams.handle(signedReq(d, "/p/" + route, body, s.clock.t)); return (await a.json()) as Record<string, any>; };
  return { teams, call, reached, release };
}

test("rewrapAll never undoes a remove, role, rekey or delete that ran while the window was out", async () => {
  const during = async (act: (s: S, t: Awaited<ReturnType<typeof team3>>) => Promise<{ status: number }>, prefix = "lbt1/member|") => {
    const s = setup();
    const t = await team3(s);
    const g = gated(s, "wrap", prefix + APP + "|" + t.rep.team + "|" + (prefix === "lbt1/member|" ? t.bob.entry : ""), "k2");
    const running = g.teams.rewrapAll("k1", "k2");
    await g.reached;
    assert.equal((await act(s, t)).status, 200);
    g.release();
    await running;
    return { s, ...t };
  };
  const removed = await during((s, t) => s.call(t.rep.d, "team/remove", { member: t.bob.entry }));
  assert.equal(removed.s.store.record("member:" + removed.bob.entry), undefined, "the removed member came back");
  const promoted = await during((s, t) => s.call(t.rep.d, "team/role", { member: t.bob.entry, role: "administrator" }));
  assert.equal((promoted.s.store.record("member:" + promoted.bob.entry) as any).role, "administrator", "the role change was undone");
  const next = secretFields();
  const rekeyed = await during((s, t) => s.call(t.bob.d, "team/rekey", { add: addOf(fresh(), t.bob.d.pub, s.clock.t), ...next }));
  assert.equal((await recoverPlan(rekeyed.s, rekeyed.inv, rekeyed.bob)).rec.body.error, "recover_failed", "the old password came back");
  assert.equal((await recoverPlan(rekeyed.s, rekeyed.inv, rekeyed.bob, next.kauth)).rec.status, 200);
  const deleted = await during((s, t) => s.call(t.rep.d, "team/delete"));
  assert.deepEqual(deleted.s.store.records("member:"), [], "a deleted team's members came back");
  assert.deepEqual(deleted.s.store.records("team:"), []);
  // a team deleted after the pass listed it, while another team's key is being moved, is skipped
  const s = setup();
  const one = await create(s), two = await create(s, "zed");
  const g = gated(s, "wrap", "lbt1/dk|" + APP + "|" + one.team + "|", "k2");
  const running = g.teams.rewrapAll("k1", "k2");
  await g.reached;
  const gone = s.call(two.d, "team/delete"); // waits in the queue behind team one's key
  await new Promise((r) => setTimeout(r, 20));
  g.release();
  assert.equal((await gone).status, 200);
  assert.equal((await running).remaining, 0);
  assert.equal(s.store.record("team:" + two.team), undefined);
});

test("a cached data key is never used past a rotation: one that overtook the load, or one by another instance", async () => {
  const s = setup();
  const { rep, bob } = await team3(s);
  const g = gated(s, "unwrap", "lbt1/dk|", "k1", 600);
  const first = g.teams.seal(rep.team, "x", new Uint8Array([1]));
  await g.reached;
  assert.deepEqual(await g.call(rep.d, "team/remove", { member: bob.entry }), {});
  g.release();
  await first;
  assert.equal((await g.teams.seal(rep.team, "x", new Uint8Array([2])))[7], 2);
  assert.deepEqual((await g.call(rep.d, "team/key")).keys.map((k: { n: number }) => k.n), [1, 2]);
  await s.teams.rotate(rep.team); // another instance over the same store
  const theirs = await s.teams.seal(rep.team, "x", new Uint8Array([3]));
  assert.equal((await g.teams.seal(rep.team, "x", new Uint8Array([4])))[7], 3);
  assert.deepEqual([...(await g.teams.open(rep.team, "x", theirs))], [3]);
});

// ---- the owed rotation (a removal whose rotation could not run) and team/key over TLS only

for (const route of ["team/remove", "team/leave"] as const) {
  for (const recovery of ["team/key", "sweep"] as const) {
    test(`${route} with the window down: the member is out, the old key is never used again, and ${recovery} rotates once the window is back`, async () => {
      const s = setup();
      let down = false;
      const flaky = { ...s.win, wrap: async (n: string, d: Uint8Array, a: string) => { if (down) throw new TeamError("window_unavailable"); return s.win.wrap(n, d, a); } };
      const events: TeamEvent[] = [];
      const teams = createTeams({ appId: APP, origin: ORIGIN, store: s.store, keyholes: s.kh, window: flaky, audiences: { google: [], apple: [] }, rules: { inactiveDays: 400, keyCacheSeconds: 600 }, now: () => s.clock.t, onEvent: (e) => { events.push(e); } });
      const call = async (d: Dev, r: string, body: unknown = {}) => { const a = await teams.handle(signedReq(d, "/p/" + r, body, s.clock.t)); return { status: a.status, body: (await a.json()) as Record<string, any> }; };
      const { rep, bob } = await team3(s);
      const dk = () => (s.store.record("team:" + rep.team) as { dk: { current: number; rotatePending?: boolean } }).dk;
      const old = await teams.seal(rep.team, "x", new Uint8Array([1]));
      down = true;
      const out = route === "team/remove" ? await call(rep.d, route, { member: bob.entry }) : await call(bob.d, route);
      assert.deepEqual([out.status, out.body], [200, {}]);
      assert.equal(await s.store.keyhole(bob.d.pub), undefined);
      assert.deepEqual([dk().current, dk().rotatePending], [1, true]);
      assert.deepEqual(events.map((e) => e.type), [route === "team/remove" ? "member-removed" : "member-left"]);
      const asked = await call(rep.d, "team/key");
      assert.deepEqual([asked.status, asked.body], [503, { error: "window_unavailable" }]);
      for (const f of [() => teams.seal(rep.team, "x", new Uint8Array([2])), () => teams.open(rep.team, "x", old), () => teams.reseal(rep.team, "x", old), () => teams.withDataKey(rep.team, () => 1)])
        await assert.rejects(f(), (e: any) => e.code === "window_unavailable" && e.status === 503);
      down = false;
      if (recovery === "sweep") assert.equal((await teams.sweep()).rotated, 1);
      else assert.deepEqual((await call(rep.d, "team/key")).body.keys.map((k: { n: number }) => k.n), [1, 2]);
      assert.deepEqual([dk().current, dk().rotatePending], [2, undefined]);
      assert.equal(events.at(-1)?.type, "key-rotated");
    });
  }
}

test("team/key on an https origin answers only over TLS: the proxy's x-forwarded-proto, else the request's url or tls", async () => {
  const s = setup();
  const { rep } = await team3(s);
  const ask = async (extra: { url?: string; tls?: boolean }, proto?: string) => {
    const req = signedReq(rep.d, "/p/team/key", {}, s.clock.t);
    const r = await s.teams.handle({ ...req, ...extra, headers: { ...(req.headers as Record<string, string>), ...(proto === undefined ? {} : { "X-Forwarded-Proto": proto }) } });
    return r.status === 200 ? 200 : [r.status, ((await r.json()) as { error: string }).error];
  };
  const no = [400, "bad_request"], plain = "http://api.example.com/p/team/key", secure = "https://api.example.com/p/team/key";
  assert.equal(await ask({ url: secure }), 200);
  assert.equal(await ask({ url: plain, tls: true }), 200);
  assert.equal(await ask({ url: plain }, "https, http"), 200);
  assert.equal(await ask({}), 200);
  assert.deepEqual(await ask({ url: plain }), no);
  assert.deepEqual(await ask({ url: "/team/key" }), no);
  assert.deepEqual(await ask({ url: secure, tls: true }, "http"), no);
  assert.deepEqual(await ask({}, " HTTP , https"), no);
});

test("team/key on an http origin (local tests) answers over http; teams and keyholes must name one origin", async () => {
  const store = new MemoryTeamStore();
  const local = "http://127.0.0.1:8787";
  const kh = createKeyholes({ appId: APP, origin: local, store });
  const make = (origin: string) => createTeams({ appId: APP, origin, store, keyholes: kh, window: keyWindow({ keys: { k: new Uint8Array(32) }, current: "k" }), audiences: { google: [], apple: [] }, rules: { inactiveDays: 400 } });
  // past the TLS check: an unsigned request is refused for its key, not as bad_request
  const r = await make("HTTP://127.0.0.1:8787").handle({ method: "POST", path: "/p/team/key", url: local + "/p/team/key", headers: {}, body: new TextEncoder().encode("{}") });
  assert.deepEqual([r.status, await r.json()], [401, { error: "key_invalid" }]);
  assert.throws(() => make("https://api.example.com"), /keyholes' origin/);
  assert.throws(() => make(local + "/p"), /scheme:\/\/host/);
});

test("provider keys or a window that time out (a DOMException, whose code is a number) are 503, not internal", async () => {
  const s = setup();
  const teams = createTeams({ appId: APP, origin: ORIGIN, store: s.store, keyholes: s.kh, window: s.win, audiences: { google: ["g-aud"], apple: [] }, rules: { inactiveDays: 400 }, now: () => s.clock.t, fetch: (async () => { throw new DOMException("timed out", "TimeoutError"); }) as unknown as typeof fetch });
  const d = fresh();
  const r = await teams.handle(signedReq(d, "/p/team/create", { team: rid(), add: addOf(fresh(), d.pub, s.clock.t), nameHash: sha("q"), kind: "google", v: rid(32), rblob: rid(60), token: token({ nonce: "n" }) }, s.clock.t));
  assert.deepEqual([r.status, await r.json()], [503, { error: "token_unavailable" }]);
});

// ---- 0.31.13 performance and concurrency (F1-F4)
const within = <T>(p: Promise<T>, ms = 1000): Promise<T | "hung"> => { let timer: NodeJS.Timeout; return Promise.race([p, new Promise<"hung">((r) => { timer = setTimeout(() => r("hung"), ms); })]).finally(() => clearTimeout(timer)); };
const googleCreate = (s: S, d: Dev, kid = "k1") => s.call(d, "team/create", { team: rid(), add: addOf(fresh(), d.pub, s.clock.t), nameHash: sha("g"), kind: "google", v: rid(32), rblob: rid(60), token: token({ nonce: "n", kid }, s.clock.t) });

test("F1: a hanging key fetch of a provider does not stall another team's verify, me or key", async () => {
  let release = () => {};
  const gate = new Promise<void>((r) => { release = r; });
  let fetches = 0;
  const s = setup({}, (async (url: string) => { fetches++; await gate; return fakeFetch(url); }) as unknown as typeof fetch);
  const rep = await create(s);
  const pending = googleCreate(s, fresh());
  await new Promise((r) => setTimeout(r, 20));
  const me = await within(s.call(rep.d, "team/me"));
  const verified = await within(s.teams.verify(signedReq(rep.d, "/p/x", {}, s.clock.t)));
  const key = await within(s.call(rep.d, "team/key"));
  release();
  await pending;
  assert.notEqual(me, "hung"); assert.notEqual(verified, "hung"); assert.notEqual(key, "hung");
  assert.equal(fetches, 1);
});

test("F1: with the provider's keys unfetchable, the SEC-151 checks still answer first (q, invite, ticket, entry), then token_unavailable", async () => {
  let down = false;
  const providerFetch = (async (url: string) => down ? new Response("", { status: 500 }) : fakeFetch(url)) as unknown as typeof fetch;
  const s = setup({}, providerFetch);
  const rep = await create(s);
  await pay(s, rep);
  const inv = await makeInvite(s, rep);
  // a Google member, joined while the keys could be fetched
  const q0 = (await qrOf(s, inv)).body.q, d0 = fresh();
  assert.equal((await s.call(d0, "team/join", { team: inv.team, q: q0, add: addOf(fresh(), d0.pub, s.clock.t), nameHash: sha("gina"), kind: "google", v: rid(32), rblob: rid(60), token: token({ nonce: sha(`lbt1|join|${q0}|${d0.pub}`) }, s.clock.t) })).status, 200);
  down = true;
  s.clock.t += 2 * 3_600_000; // the cached keys are out
  await pay(s, rep);
  const q = (await qrOf(s, inv)).body.q;
  const google = { kind: "google", v: rid(32), rblob: rid(60), token: token({ nonce: "n" }, s.clock.t) };
  const join = async (over: Record<string, unknown>) => { const d = fresh(); return (await s.call(d, "team/join", { team: inv.team, q, add: addOf(fresh(), d.pub, s.clock.t), nameHash: sha("new"), ...google, ...over })).body.error; };
  assert.equal(await join({ q: rid() }), "qr_expired");
  assert.equal(await join({ team: rid() }), "invite_invalid");
  assert.equal(await join({ nameHash: sha("gina") }), "name_taken");
  assert.equal(await join({}), "token_unavailable");
  assert.equal((await s.call(rep.d, "team/create", { ...google })).body.error, "already_in_entry");
  const c = fresh();
  assert.equal((await s.call(c, "team/claim", { team: inv.team, ticket: rid(), nameHash: sha("new"), add: addOf(fresh(), c.pub, s.clock.t), ...google })).body.error, "ticket_invalid");
  const recover = async (q: string) => (await s.call(fresh(), "team/recover", { team: inv.team, q, nameHash: sha("gina"), token: google.token })).body.error;
  assert.equal(await recover(rid()), "qr_expired");
  assert.equal(await recover(q), "token_unavailable");
});

test("F1: recover never fetches inside the queue, whatever issuer the token names; unfetchable keys are no failed strike", async () => {
  let hang: Promise<void> | undefined;
  const s = setup({}, (async (url: string) => { if (!hang) return fakeFetch(url); await hang; return new Response("", { status: 500 }); }) as unknown as typeof fetch);
  const rep = await create(s);
  await pay(s, rep);
  const inv = await makeInvite(s, rep);
  const q0 = (await qrOf(s, inv)).body.q, d0 = fresh();
  assert.equal((await s.call(d0, "team/join", { team: inv.team, q: q0, add: addOf(fresh(), d0.pub, s.clock.t), nameHash: sha("gina"), kind: "google", v: rid(32), rblob: rid(60), token: token({ nonce: sha(`lbt1|join|${q0}|${d0.pub}`) }, s.clock.t) })).status, 200);
  s.clock.t += 2 * 3_600_000; // the cached keys are out
  await pay(s, rep);
  const other = await create(s, "bob");
  const q = (await qrOf(s, inv)).body.q;
  const recover = async (iss?: string) => {
    let release = () => {};
    hang = new Promise<void>((r) => { release = r; });
    const pending = s.call(fresh(), "team/recover", { team: inv.team, q, nameHash: sha("gina"), token: token({ nonce: "n", ...(iss ? { iss } : {}) }, s.clock.t) });
    await new Promise((r) => setTimeout(r, 20));
    const verified = await within(s.teams.verify(signedReq(other.d, "/p/x", {}, s.clock.t)), 500);
    release();
    const answer = (await pending).body.error;
    assert.notEqual(verified, "hung", "the queue waited for the provider: " + iss);
    return answer;
  };
  for (let i = 0; i < 6; i++) assert.equal(await recover(), "token_unavailable"); // no strike: five would lock
  assert.equal(await recover("https://appleid.apple.com"), "recover_failed");
  assert.equal(await recover("https://issuer.example"), "recover_failed");
});

test("F1: a key fetch that never answers ends in token_unavailable at the time limit", async () => {
  const hang = ((_: string, init?: RequestInit) => new Promise((_r, reject) => { init?.signal?.addEventListener("abort", () => reject(init.signal!.reason)); })) as unknown as typeof fetch;
  const check = tokenChecker({ audiences: { google: ["g-aud"], apple: ["a-aud"] }, fetch: hang, now: () => T0, fetchTimeoutMs: 30 } as TokenRules, refuseCode);
  assert.equal(await within(check("google", token({ nonce: "n" }), "n").then(() => "ok", (e) => e.message)), "token_unavailable");
});

test("F2: concurrent and unknown-kid checks share one fetch, and an unknown kid fetches again only after the cooldown", async () => {
  let fetches = 0, at = T0;
  const counting = (async (url: string) => { fetches++; await new Promise((r) => setTimeout(r, 5)); return fakeFetch(url); }) as unknown as typeof fetch;
  const check = tokenChecker({ audiences: { google: ["g-aud"], apple: ["a-aud"] }, fetch: counting, now: () => at }, refuseCode) as ReturnType<typeof tokenChecker> & { warm?: (p: "google", kid?: string) => Promise<void> };
  const run = (kid: string) => check("google", token({ nonce: "n", kid }, at), "n").then(() => "ok", (e) => e.message as string);
  const many = async (kid: string) => [...new Set(await Promise.all(Array.from({ length: 50 }, () => run(kid))))];
  assert.deepEqual(await many("k1"), ["ok"]); assert.equal(fetches, 1, "an empty cache: one fetch");
  assert.deepEqual(await many("nope"), ["token_invalid"]); await check.warm?.("google", "nope"); assert.equal(fetches, 1, "within the cooldown: none");
  at += 30_000;
  assert.deepEqual(await many("nope"), ["token_invalid"]); assert.equal(fetches, 2, "after it: one");
  await Promise.all(Array.from({ length: 50 }, () => check.warm!("google", "nope"))); assert.equal(fetches, 2);
  at += 30_000;
  await Promise.all(Array.from({ length: 50 }, () => check.warm!("google", "nope"))); assert.equal(fetches, 3);
});

test("F2: inside the queue an unknown kid does not fetch again for a request that was warmed", async () => {
  let fetches = 0;
  const s = setup({}, (async (url: string) => { fetches++; return fakeFetch(url); }) as unknown as typeof fetch);
  for (let i = 0; i < 20; i++) assert.equal((await googleCreate(s, fresh(), "nope")).body.error, "token_invalid");
  assert.equal(fetches, 1);
});

test("F3: verify and me read the team record once, and a day's first request still keeps lastActive", async () => {
  const s = setup();
  const rep = await create(s);
  let reads = 0;
  const record = s.store.record.bind(s.store);
  s.store.record = ((k: string) => { if (k === "team:" + rep.team) reads++; return record(k); }) as typeof s.store.record;
  await s.teams.verify(signedReq(rep.d, "/p/x", {}, s.clock.t));
  assert.equal(reads, 1, "verify");
  reads = 0;
  assert.equal((await s.call(rep.d, "team/me")).status, 200);
  assert.equal(reads, 1, "me");
  s.clock.t += 86_400_000;
  await s.teams.verify(signedReq(rep.d, "/p/x", {}, s.clock.t));
  assert.equal((record("team:" + rep.team) as any).lastActive, Math.floor(s.clock.t / 86_400_000) * 86_400_000);
});

test("F4: me, leave and delete read only their own team's members", async () => {
  const s = setup();
  const { rep, bob, carol } = await team3(s);
  const other = await create(s, "zed");
  const prefixes: string[] = [];
  const records = s.store.records.bind(s.store);
  s.store.records = ((p: string) => { prefixes.push(p); return records(p); }) as typeof s.store.records;
  const members = async () => ((await s.call(rep.d, "team/me")).body.members as { member: string }[]).map((m) => m.member).sort();
  assert.deepEqual(await members(), [rep.entry, bob.entry, carol.entry].sort());
  await s.store.write({ set: [], delete: [], put: [[`name:${rep.team}:${sha("orphan")}`, { entry: rid() }]] });
  assert.deepEqual(await members(), [rep.entry, bob.entry, carol.entry].sort(), "a name with no member record is skipped");
  assert.equal((await s.call(rep.d, "team/leave")).body.error, "last_representative");
  assert.equal((await s.call(rep.d, "team/delete")).status, 200);
  assert.ok(!prefixes.includes("member:"), "no scan of every team's members");
  assert.deepEqual([...records("name:" + rep.team + ":")], []);
  assert.deepEqual([...records("member:")].map(([k]) => k), ["member:" + other.entry]);
  assert.equal(await s.store.keyhole(bob.d.pub), undefined);
  assert.equal((await s.call(other.d, "team/leave")).body.deleted, true);
  assert.ok(!prefixes.includes("member:"));
});


// ---- contract 1.77

test("a self-only reference needs no key: any role, a read-only team, one spend; an explicit null, empty or non-string key is refused", async () => {
  const s = setup();
  const { rep, bob, carol, inv } = await team3(s);
  assert.equal((await s.call(rep.d, "team/role", { member: carol.entry, role: "administrator" })).status, 200);
  assert.equal((await s.call(rep.d, "team/invite/revoke", { id: inv.id })).status, 200);
  s.clock.t += 40 * 86_400_000; // unpaid: read-only
  assert.equal((await s.call(bob.d, "team/me")).body.writable, false);
  for (const key of [null, "", 5])
    assert.equal((await s.call(bob.d, "team/recover/authorize", { team: bob.team, key })).body.error, "bad_request", JSON.stringify(key));
  assert.equal(s.store.records("replacement:").length, 0);
  for (const m of [rep, bob, carol]) {
    const { replacement } = (await s.call(m.d, "team/recover/authorize", { team: m.team })).body;
    const next = fresh();
    const body = { team: m.team, nameHash: sha(m.name), replacement };
    assert.equal((await s.call(next, "team/join", { ...body, q: replacement })).body.error, "qr_expired", "never admits a new member");
    assert.equal((await s.call(next, "team/recover/begin", { ...body, nameHash: sha("someone else") })).body.error, "replacement_invalid");
    assert.equal((await s.call(next, "team/recover/begin", body)).status, 200);
    const two = await Promise.all([s.call(next, "team/recover", { ...body, kauth: m.kauth }), s.call(next, "team/recover", { ...body, kauth: m.kauth })]);
    assert.deepEqual(two.map((r) => r.status).sort(), [200, 403]);
    assert.equal((await s.call(fresh(), "team/recover", { ...body, kauth: m.kauth })).body.error, "replacement_invalid");
    assert.equal((await s.call(next, "keys/accept", { add: addOf(m.R, next.pub, s.clock.t) })).status, 200);
    assert.equal((await s.call(next, "team/me")).body.entry, m.entry);
  }
});

test("a self-only reference recovers with a Google sign-in whose nonce names the reference and the new key", async () => {
  const s = setup();
  const d = fresh(), R = fresh(), v = rid(32), team = rid(), rblob = rid(60), n = rid();
  const made = await s.call(d, "team/create", { team, add: addOf(R, d.pub, s.clock.t), nameHash: sha("gail"), kind: "google", v, rblob, token: token({ nonce: sha(`lbt1|create|${n}|${d.pub}`) }) }, { n });
  assert.equal(made.status, 200, JSON.stringify(made.body));
  const { replacement } = (await s.call(d, "team/recover/authorize", { team })).body;
  const next = fresh();
  const body = { team, nameHash: sha("gail"), replacement };
  const wrong = await s.call(next, "team/recover", { ...body, token: token({ nonce: sha(`lbt1|recover|${replacement}|${d.pub}`) }) });
  assert.equal(wrong.body.error, "recover_failed");
  const ok = await s.call(next, "team/recover", { ...body, token: token({ nonce: sha(`lbt1|recover|${replacement}|${next.pub}`) }) });
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
});

test("a reference takes 30 requests, one count a request, and dies with its sponsor or member", async () => {
  const s = setup();
  const { rep, bob } = await team3(s);
  const next = fresh();
  const link = async () => ({ team: bob.team, nameHash: sha(bob.name), replacement: (await s.call(bob.d, "team/recover/authorize", { team: bob.team })).body.replacement as string });
  const tries = (replacement: string) => (s.store.record("rateq:" + sha(replacement)) as { n: number } | undefined)?.n;
  let body = await link();
  assert.equal((await s.call(next, "team/recover", { ...body, kauth: rid(32) })).body.error, "recover_failed");
  assert.equal(tries(body.replacement), 1, "one recover is one count");
  const other = { ...body, nameHash: sha("nobody") }; // wrong names count too, and spend no member's quota
  for (let i = 1; i < 30; i++) assert.equal((await s.call(next, "team/recover/begin", other)).body.error, "replacement_invalid");
  const over = await s.call(next, "team/recover/begin", body);
  assert.equal(over.body.error, "too_many_attempts");
  assert.ok(Number(over.headers.get("retry-after")) > 0);
  body = await link();
  assert.equal((await s.call(next, "team/recover/begin", body)).status, 200);
  assert.equal((await s.call(rep.d, "team/remove", { member: bob.entry })).status, 200);
  assert.equal((await s.call(next, "team/recover/begin", body)).body.error, "replacement_invalid");
});

test("grantUntil extends and never shortens, inside 400 days, and tells only of a change", async () => {
  const s = setup();
  const rep = await create(s);
  const day = 86_400_000;
  const written = () => s.events.filter((e) => e.type === "until-written").length;
  assert.deepEqual(await s.teams.grantUntil(rep.team, s.clock.t + 10 * day), { until: s.clock.t + 10 * day, writable: true });
  assert.deepEqual(await s.teams.grantUntil(rep.team, s.clock.t + 20 * day), { until: s.clock.t + 20 * day, writable: true });
  assert.deepEqual(await s.teams.grantUntil(rep.team, s.clock.t + 5 * day), { until: s.clock.t + 20 * day, writable: true });
  assert.equal(written(), 2);
  const paid = await pay(s, rep, 31);
  await s.teams.grantUntil(rep.team, s.clock.t + 25 * day);
  assert.equal((s.store.record("team:" + rep.team) as any).until.s !== undefined, true, "the signed date stays");
  assert.equal((await s.call(rep.d, "team/me")).body.until.until, paid);
  assert.equal((await s.teams.grantUntil(rep.team, s.clock.t + 400 * day)).until, s.clock.t + 400 * day);
  for (const bad of [s.clock.t, s.clock.t + 400 * day + 1, 1.5, Number.NaN])
    await assert.rejects(s.teams.grantUntil(rep.team, bad), (e: any) => e.code === "until_invalid");
  await assert.rejects(s.teams.grantUntil("short", s.clock.t + day), (e: any) => e.code === "bad_request");
  await assert.rejects(s.teams.grantUntil(rid(), s.clock.t + day), (e: any) => e.code === "not_member");
});

test("keyVersions reads the numbers without the window", async () => {
  const s = setup();
  const rep = await create(s);
  await s.teams.rotate(rep.team);
  s.win.unwrap = s.win.wrap = async () => { throw new Error("the window must not be asked"); };
  s.win.current = () => { throw new Error("the window must not be asked"); };
  assert.deepEqual(await s.teams.keyVersions(rep.team), { current: 2, versions: [1, 2] });
  await assert.rejects(s.teams.keyVersions(rid()), (e: any) => e.code === "not_member");
});

test("an idle cached key is zeroed at its time without another call", async () => {
  const s = setup({ keyCacheSeconds: 1 });
  const rep = await create(s);
  const unwrap = s.win.unwrap.bind(s.win);
  const held: Uint8Array[] = [];
  s.win.unwrap = async (n, b, a) => { const k = await unwrap(n, b, a); held.push(k); return k; };
  await s.teams.withDataKey(rep.team, () => undefined);
  assert.ok(held[0]!.some((b) => b !== 0));
  await new Promise((r) => setTimeout(r, 1100));
  assert.ok(held[0]!.every((b) => b === 0));
});

// ---- contract 1.79: handle() with no queue of the product's own around it

test("1.79: a recovery admits its key once when accept, leave and a second accept are sent together", async () => {
  const s = setup();
  const { bob, inv } = await team3(s);
  const { d, rec } = await recoverPlan(s, inv, bob);
  assert.equal(rec.status, 200, JSON.stringify(rec.body));
  const [first, left, second] = await Promise.all([
    s.call(d, "keys/accept", { add: addOf(bob.R, d.pub, s.clock.t) }),
    s.call(d, "keys/leave", {}),
    s.call(d, "keys/accept", { add: addOf(bob.R, d.pub, s.clock.t - 1) }),
  ]);
  assert.equal(first.status, 200, JSON.stringify(first.body));
  assert.equal(left.status, 200, JSON.stringify(left.body));
  assert.equal(second.body.error, "team_entry");
  assert.equal(await s.store.keyhole(d.pub), undefined);
});

test("1.79: a team/key between a removal and its rotation makes one new version, not two", async () => {
  const s = setup();
  const { rep, bob } = await team3(s);
  const [removed, key] = await Promise.all([s.call(rep.d, "team/remove", { member: bob.entry }), s.call(rep.d, "team/key", {})]);
  assert.equal(removed.status, 200, JSON.stringify(removed.body));
  assert.equal(key.status, 200, JSON.stringify(key.body));
  assert.equal((await s.teams.keyVersions(rep.team)).current, 2);
});
