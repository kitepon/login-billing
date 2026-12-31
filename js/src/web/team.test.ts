import { test, mock } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createECDH, createHash, createPublicKey, pbkdf2Sync, verify as nodeVerify } from "node:crypto";
import { BrowserError } from "./codec.js";
import { JOIN } from "./device.js";
import { asked as askedUrl, fakeHost, fakeIndexedDb, giveToken, type FakeHost } from "./host.test.js";
import { InvitePage, IndexedDbTeamKeyStore, MemoryTeamKeyStore, TeamDevice, deriveKeys, gcmOpen, gcmSeal, nameHashOf, normName, openRecord, parseInvite, parseSelfDeviceLink, parseTeamLink, providerKenc, recordVersion, sealRecord, signAdd, tokenNonce, untilText, addText, wrapR, deviceLabel, type StoredTeamKey, type TeamProof } from "./team.js";

type J = Record<string, any>;
const V = JSON.parse(readFileSync(new URL("../../../vectors/team/cases.json", import.meta.url), "utf8")) as J;
const APP: string = V.appId;
const ORIGIN = "https://api.example.com";
const TEAM_URL = ORIGIN + "/p/team/";
const KEYS_URL = ORIGIN + "/p/keys/";
const N = BigInt("0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");

const b64u = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const unb = (s: string) => new Uint8Array(Buffer.from(s, "base64url"));
const sha = (s: string | Uint8Array) => createHash("sha256").update(s).digest();
const pubKey = (pub: string) => { const raw = Buffer.from(pub, "base64url"); return createPublicKey({ key: { kty: "EC", crv: "P-256", x: raw.subarray(1, 33).toString("base64url"), y: raw.subarray(33).toString("base64url") }, format: "jwk" }); };
const sigOk = (pub: string, text: string, s: string) => nodeVerify("sha256", Buffer.from(text), { key: pubKey(pub), dsaEncoding: "ieee-p1363" }, Buffer.from(s, "base64url"));
const lowS = (s: string) => BigInt("0x" + Buffer.from(s, "base64url").subarray(32).toString("hex")) <= N / 2n;
const part = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
const jwt = (claims: J) => [part({ alg: "RS256" }), part({ iss: "https://accounts.google.com", aud: "web", exp: 4_000_000_000, ...claims }), part("sig")].join(".");
const tick = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
const err = async (p: Promise<unknown>) => p.then(() => "no error", (e: unknown) => (e instanceof BrowserError ? e.code : "other:" + String(e)));

// ---- an in-test server: the documented JSON, every signed header checked byte for byte

interface Member { entry: string; team: string; nameHash: string; kind: string; v: string; check: string; rblob: string; rpub: string; role: string }
interface Call { route: string; body: J; k?: string; n?: string; signed: boolean }

function server(o: { dk?: { n: number; key: string }[]; until?: J | null; reps?: string[] } = {}) {
  const members = new Map<string, Member>();
  const byKey = new Map<string, Member>();
  const teams = new Map<string, { q?: string }>();
  const log: Call[] = [];
  const refuse = new Map<string, { status: number; error: string }>();
  const dk = { list: o.dk ?? [{ n: 1, key: b64u(new Uint8Array(32).fill(7)) }] };
  const asked: string[] = []; // entries whose R signed keys/others
  const respond = (status: number, v: J) => new Response(JSON.stringify(v), { status, headers: { "content-type": "application/json" } });
  const fail = (status: number, error: string) => { throw { status, error }; };
  const checkOf = (b: J, op: string, k: string, n: string, kind: string, v: string) => {
    if (kind === "password") return b64u(sha(Buffer.from(b.kauth, "base64url")));
    const payload = JSON.parse(Buffer.from(b.token.split(".")[1], "base64url").toString());
    if (payload.nonce !== b64u(sha("lbt1|" + op + "|" + (b.q ?? b.replacement ?? n) + "|" + k))) fail(401, "token_invalid");
    return b64u(sha("lbt1/id|" + APP + "|" + v + "|" + kind + ":" + payload.sub));
  };
  const addOk = (b: J, k: string) => {
    const a = b.add;
    if (!a || a.key !== k || a.role !== "child" || Math.abs(a.issued - Date.now()) > 600000) fail(403, "add_not_yours");
    if (!lowS(a.s) || !sigOk(a.signer, addText(APP, a.key, a.issued, a.signer), a.s)) fail(403, "add_invalid");
  };
  const secretOk = (b: J) => { for (const f of ["v", "kind", "rblob"]) if (typeof b[f] !== "string") fail(403, "secret_invalid"); };
  const member = (k: string) => byKey.get(k) ?? fail(401, "not_signed_in");
  const enter = (op: string, b: J, k: string, n: string): J => {
    secretOk(b); addOk(b, k);
    if ([...members.values()].some((m) => m.team === b.team && m.nameHash === b.nameHash)) fail(409, "name_taken");
    const m: Member = { entry: b64u(sha(k)).slice(0, 22), team: b.team, nameHash: b.nameHash, kind: b.kind, v: b.v, check: checkOf(b, op, k, n, b.kind, b.v), rblob: b.rblob, rpub: b.add.signer, role: op === "create" ? "representative" : "member" };
    members.set(m.entry, m); byKey.set(k, m);
    return { team: b.team, entry: m.entry, role: m.role };
  };
  const reKey = (op: string, b: J, k: string, n: string): J => {
    const m = member(k);
    secretOk(b); addOk(b, k);
    Object.assign(m, { kind: b.kind, v: b.v, check: checkOf(b, op, k, n, b.kind, b.v), rblob: b.rblob, rpub: b.add.signer });
    return { entry: m.entry };
  };
  const routes: Record<string, (b: J, k: string, n: string) => J> = {
    create: (b, k, n) => { teams.set(b.team, {}); return enter("create", b, k, n); },
    join: (b, k, n) => { if (teams.get(b.team)?.q !== b.q) fail(403, "qr_expired"); return enter("join", b, k, n); },
    "recover/begin": (b) => { const m = [...members.values()].find((x) => x.team === b.team && x.nameHash === b.nameHash); return m ? { kind: m.kind, v: m.v } : { kind: "password", v: b64u(sha("fake")) }; },
    recover: (b, k, n) => {
      const m = [...members.values()].find((x) => x.team === b.team && x.nameHash === b.nameHash);
      if (!m) fail(403, "recover_failed");
      let check = "";
      try { check = checkOf(b, "recover", k, n, m!.kind, m!.v); } catch { fail(403, "recover_failed"); }
      if (check !== m!.check) fail(403, "recover_failed");
      return { entry: m!.entry, rpub: m!.rpub, rblob: m!.rblob };
    },
    accept: (b, k) => {
      const m = [...members.values()].find((x) => x.rpub === b.add?.signer) ?? fail(403, "signer_not_parent");
      addOk(b, k);
      byKey.set(k, m);
      return { entry: m.entry, role: "child" };
    },
    others: (_b, k) => { const m = [...members.values()].find((x) => x.rpub === k) ?? fail(403, "not_parent"); asked.push(m.entry); return { removed: 0, pending: true }; },
    "cancel-recovery": (b, k, n) => reKey("cancel", b, k, n),
    rekey: (b, k, n) => reKey("rekey", b, k, n),
    invite: (_b, k) => ({ id: "i1", team: member(k).team, secret: "s" }),
    "invite/revoke": (_b, k) => { member(k); return {}; },
    "invite/list": (_b, k) => ({ invites: [{ id: "i1", member: member(k).entry, created: 1 }] }),
    role: (_b, k) => { member(k); return {}; },
    remove: (_b, k) => { member(k); return {}; },
    leave: (_b, k) => {
      const m = member(k), last = [...members.values()].filter((x) => x.team === m.team).length === 1;
      for (const [key, x] of byKey) if (x === m || (last && x.team === m.team)) byKey.delete(key);
      members.delete(m.entry);
      return last ? { deleted: true } : {};
    },
    delete: (_b, k) => {
      const m = member(k);
      if (m.role !== "representative") fail(403, "not_allowed");
      for (const [key, x] of byKey) if (x.team === m.team) byKey.delete(key);
      for (const [e, x] of members) if (x.team === m.team) members.delete(e);
      return { deleted: true };
    },
    me: (_b, k) => { const m = member(k); return { team: m.team, entry: m.entry, role: m.role, until: o.until ?? null, writableUntil: null, writable: false, representativeKeys: o.reps ?? [] }; },
    key: (_b, k) => { member(k); return { keys: dk.list }; },
    qr: (b) => {
      if (b.invite !== "secret-ok") fail(403, "invite_invalid");
      const t = teams.get(b.team) ?? teams.set(b.team, {}).get(b.team)!;
      t.q = b64u(crypto.getRandomValues(new Uint8Array(16)));
      return { q: t.q, exp: Date.now() + 600000 };
    },
  };
  const fetchFn = (async (input: string, init: RequestInit) => {
    const u = new URL(input);
    const route = u.pathname.replace(/^\/p\/(team|keys)\//, "");
    const raw = init.body as string, body = JSON.parse(raw) as J;
    try {
      assert.equal(init.method, "POST");
      const forced = refuse.get(route);
      let k: string | undefined, n: string | undefined;
      if (route !== "qr") {
        const h = /^v1 k=(\S{87}) t=(\d+) n=(\S{22}) s=(\S{86})$/.exec((init.headers as J)["Login-Billing-Key"] ?? "");
        if (!h) fail(401, "key_invalid");
        [k, n] = [h![1]!, h![3]!];
        const text = ["lbk1", "req", APP, k, "POST", u.pathname + u.search, b64u(sha(raw)), u.origin, h![2], n].join("\n");
        if (!lowS(h![4]!) || !sigOk(k, text, h![4]!)) fail(401, "key_invalid");
      } else assert.equal((init.headers as J)["Login-Billing-Key"], undefined);
      log.push({ route, body, k, n, signed: route !== "qr" });
      if (forced) fail(forced.status, forced.error);
      return respond(200, routes[route]!(body, k ?? "", n ?? ""));
    } catch (e) {
      if (e && typeof e === "object" && "status" in e) return respond((e as J).status, { error: (e as J).error });
      throw e;
    }
  }) as unknown as typeof fetch;
  return { fetch: fetchFn, log, members, byKey, teams, refuse, dk, routes: () => log.map((c) => c.route) };
}

const PW = "correct horse battery";
const google = (sub = "1234567890", asked: string[] = []): TeamProof => ({ provider: "google", signIn: async (nonce) => { asked.push(nonce); return jwt({ nonce, sub }); } });
class SpyStore extends MemoryTeamKeyStore {
  readonly puts: string[] = [];
  override async put(label: string, key: StoredTeamKey) { this.puts.push(label); return super.put(label, key); }
}
function device(srv = server(), store = new SpyStore()) {
  return { srv, store, dev: new TeamDevice(APP, store, { teamUrl: TEAM_URL, keysUrl: KEYS_URL, fetch: srv.fetch }) };
}
const linkOf = (team: string, q: string) => JOIN + APP + "#lbt1:" + team + "." + q;
const openIn = (srv: ReturnType<typeof server>, team: string) => { const q = b64u(crypto.getRandomValues(new Uint8Array(16))); srv.teams.get(team)!.q = q; return linkOf(team, q); };
const pubOfD = async (store: SpyStore, team: string) => b64u(new Uint8Array(await crypto.subtle.exportKey("raw", (await store.find(team))!.pair.publicKey)));

// ---- the shared vectors

test("vectors: every name normalises as listed and hashes to its nameHash", async () => {
  for (const c of V.names) {
    assert.equal(normName(c.input), c.norm ?? undefined, JSON.stringify(c.input));
    if (c.norm !== null) assert.equal(await nameHashOf(APP, V.team, normName(c.input)!), c.nameHash);
  }
});

test("vectors: PBKDF2 to Kenc and Kauth (also from the decomposed password), the provider Kenc", async () => {
  const p = V.password, nh = await nameHashOf(APP, V.team, "alice");
  const k = await deriveKeys(p.password, APP, V.team, nh, p.v);
  assert.equal(b64u(k.kenc), p.Kenc);
  assert.equal(b64u(k.kauth), p.Kauth);
  const d = await deriveKeys(V.nfkc.password.normalize("NFD"), APP, V.team, nh, p.v);
  assert.equal(b64u(d.kenc), b64u(sha(Buffer.concat([Buffer.from("lbt1/enc|"), Buffer.from(V.nfkc.M, "base64url")]))));
  assert.equal(b64u(await providerKenc(APP, V.provider.v, V.provider.provider, V.provider.sub)), V.provider.Kenc);
});

test("vectors: the R blob with the fixed nonce, R's scalar to its public key, the add text and both signatures", async () => {
  const R = V.R, d = unb(R.d), kenc = unb(R.rblobKey);
  assert.equal(await wrapR(kenc, APP, V.team, R.pub, d, unb(R.rblobNonce)), R.rblob);
  assert.deepEqual(await gcmOpen(kenc, R.aad, unb(R.rblob)), d);
  const e = createECDH("prime256v1"); e.setPrivateKey(Buffer.from(d));
  assert.equal(e.getPublicKey().toString("base64url"), R.pub);
  assert.equal(addText(APP, V.add.key, V.add.issued, V.add.signer), V.add.text);
  assert.equal(sigOk(V.add.signer, V.add.text, V.add.s), true, "the kept signature");
  const mine = await signAdd(APP, d, R.pub, V.add.key, V.add.issued);
  assert.deepEqual([mine.key, mine.role, mine.issued, mine.signer], [V.add.key, "child", V.add.issued, V.add.signer]);
  assert.equal(lowS(mine.s) && sigOk(R.pub, V.add.text, mine.s), true, "mine verifies and has a low s");
  assert.deepEqual(Object.keys(mine), ["key", "role", "issued", "signer", "s"]);
  const u = V.until;
  assert.equal(untilText(APP, u.team, u.until, u.issued, u.signer), u.text);
  assert.equal(sigOk(u.signer, u.text, u.s), true);
});

test("vectors: the lbd1 record with the fixed nonce, its version, the window blob", async () => {
  const L = V.lbd1, w = V.window;
  assert.equal(await sealRecord(APP, V.team, L.n, unb(L.dk), L.context, Buffer.from(L.plain), unb(L.nonce)), L.record);
  assert.equal(recordVersion(L.record), 1);
  assert.equal(Buffer.from(await openRecord(APP, V.team, unb(L.dk), L.context, L.record)).toString(), L.plain);
  assert.equal(await err(openRecord(APP, V.team, unb(L.dk), "rec-2", L.record)), "blob_invalid");
  assert.equal(await err(openRecord(APP, V.team, unb(L.dk), L.context, "AAAA")), "record_invalid");
  assert.equal(b64u(await gcmSeal(unb(w.key), w.aad, unb(w.data), unb(w.nonce))), w.blob);
  assert.deepEqual(await gcmOpen(unb(w.key), w.aad, unb(w.blob)), unb(w.data));
});

test("vectors: the lbt1, lbi1 and lbs1 links are taken exactly as listed", () => {
  for (const c of V.links.lbs1) assert.deepEqual(parseSelfDeviceLink(c.text), c.ok ? { team: c.team, replacement: c.replacement } : undefined, c.text);
  for (const c of V.links.lbt1) assert.deepEqual(parseTeamLink(c.text), c.ok ? { team: c.team, q: c.q } : undefined, c.text);
  for (const c of V.links.lbi1) assert.deepEqual(parseInvite(c.text), c.ok ? { team: c.team, secret: c.secret } : undefined, c.text);
});

test("vectors: the token nonce of every op", async () => {
  for (const t of V.tokenNonces) assert.equal(await tokenNonce(t.op, t.q, t.D), t.nonce, t.op);
});

// ---- the calls

test("create (password): one signed request of the documented body, D adopted under its label, R's blob opens under Kenc, no pending key left", async () => {
  const { srv, store, dev } = device();
  const r = await dev.create("  Alice ", PW);
  const c = srv.log[0]!, team = c.body.team as string, nh = await nameHashOf(APP, team, "alice");
  assert.deepEqual(Object.keys(c.body), ["team", "add", "nameHash", "kind", "v", "kauth", "rblob"]);
  assert.deepEqual([c.body.nameHash, c.body.kind, c.body.v.length, c.body.kauth.length, unb(c.body.rblob).length], [nh, "password", 43, 43, 60]);
  assert.equal(unb(team).length, 16);
  assert.deepEqual(r, { team, entry: [...srv.members.values()][0]!.entry, role: "representative" });
  const rec = store.kept.get(await deviceLabel(APP, team, r.entry))!;
  assert.deepEqual([rec.team, rec.entry, rec.nameHash, rec.pair.privateKey.extractable], [team, r.entry, nh, false]);
  assert.equal(c.k, await pubOfD(store, team), "signed by the key now held");
  assert.deepEqual([...store.kept.keys()], [await deviceLabel(APP, team, r.entry)], "the pending slot is empty again");
  assert.ok(store.puts.includes("pending"), "D was held pending first");
  const m = pbkdf2Sync(Buffer.from(PW), Buffer.from("lbt1/pw|" + APP + "|" + team + "|" + nh + "|" + c.body.v), 600000, 32, "sha256");
  const kenc = sha(Buffer.concat([Buffer.from("lbt1/enc|"), m]));
  assert.equal(c.body.kauth, b64u(sha(Buffer.concat([Buffer.from("lbt1/auth|"), m]))));
  assert.equal(unb(await gcmOpen(kenc, "lbt1/r|" + APP + "|" + team + "|" + c.body.add.signer, unb(c.body.rblob)).then(b64u)).length, 32);
});

test("create (provider): the nonce is the request's own header n, the token goes in, no kauth", async () => {
  const { srv, dev } = device();
  const asked: string[] = [];
  await dev.create("alice", google("sub-1", asked));
  const c = srv.log[0]!;
  assert.equal(asked.length, 1);
  assert.equal(asked[0], b64u(sha("lbt1|create|" + c.n + "|" + c.k)));
  assert.deepEqual(Object.keys(c.body), ["team", "add", "nameHash", "kind", "v", "token", "rblob"]);
  assert.equal(c.body.kind, "google");
  const kenc = sha("lbt1/k|" + APP + "|" + c.body.v + "|google:sub-1");
  assert.equal((await gcmOpen(kenc, "lbt1/r|" + APP + "|" + c.body.team + "|" + c.body.add.signer, unb(c.body.rblob))).length, 32);
});

test("password too short and name invalid are refused before anything is sent or kept", async () => {
  const { srv, store, dev } = device();
  assert.equal(await err(dev.create("alice", "short")), "password_too_short");
  assert.equal(await err(dev.create("alice", "ｐａｓｓ１２３")), "password_too_short");
  assert.equal(await err(dev.create("alice", "")), "password_too_short");
  assert.equal(await err(dev.create("", PW)), "name_invalid");
  assert.equal(await err(dev.create("a\u0001b", PW)), "name_invalid");
  assert.equal(await err(dev.create("x".repeat(33), PW)), "name_invalid");
  assert.equal(await err(dev.create("alice", { provider: "github" as "google", signIn: async () => "" })), "provider_invalid");
  assert.equal(await err(dev.join("https://x/#lbt1:bad", "alice", PW)), "link_invalid");
  assert.deepEqual([srv.log.length, store.puts.length, store.kept.size], [0, 0, 0]);
});

test("join (password and provider): q from the link, the nonce of join over that q and D, the documented body", async () => {
  const a = device();
  const { team } = await a.dev.create("alice", PW);
  const link = openIn(a.srv, team), q = parseTeamLink(link)!.q;
  const b = device(a.srv), asked: string[] = [];
  const rb = await b.dev.join(link, "Bob", PW);
  assert.deepEqual([rb.team, rb.role], [team, "member"]);
  const c = a.srv.log.at(-1)!;
  assert.deepEqual(Object.keys(c.body), ["team", "q", "add", "nameHash", "kind", "v", "kauth", "rblob"]);
  assert.deepEqual([c.body.team, c.body.q, c.body.nameHash], [team, q, await nameHashOf(APP, team, "bob")]);
  const g = device(a.srv);
  await g.dev.join(openIn(a.srv, team), "carol", google("sub-c", asked));
  const j = a.srv.log.at(-1)!;
  assert.equal(asked[0], b64u(sha("lbt1|join|" + j.body.q + "|" + j.k)));
  assert.deepEqual(Object.keys(j.body), ["team", "q", "add", "nameHash", "kind", "v", "token", "rblob"]);
  assert.equal(await err(g.dev.join(openIn(a.srv, team), "carol", PW)), "name_taken");
});

test("a failed join leaves no key: the pending slot is cleared on a refusal and on a network failure", async () => {
  const a = device();
  const { team } = await a.dev.create("alice", PW);
  const b = device(a.srv);
  assert.equal(await err(b.dev.join(linkOf(team, b64u(new Uint8Array(16))), "bob", PW)), "qr_expired");
  assert.ok(b.store.puts.includes("pending"), "D was held pending");
  assert.equal(b.store.kept.size, 0);
  assert.equal(await err(b.dev.join(openIn(a.srv, team), "alice", PW)), "name_taken");
  assert.equal(b.store.kept.size, 0);
  const down = new TeamDevice(APP, b.store, { teamUrl: TEAM_URL, keysUrl: KEYS_URL, fetch: (async () => { throw new TypeError("secret detail"); }) as unknown as typeof fetch });
  assert.equal(await err(down.join(openIn(a.srv, team), "bob", PW)), "request_failed");
  assert.equal(b.store.kept.size, 0);
  assert.equal(await err(b.dev.invite(team)), "not_member");
});

test("recover (password): begin, recover, the add signed by the opened R, keys/accept signed by the fresh D, adopted under the entry's label", async () => {
  const a = device();
  const { team, entry } = await a.dev.create("alice", PW);
  const link = openIn(a.srv, team), q = parseTeamLink(link)!.q;
  const b = device(a.srv);
  assert.deepEqual(await b.dev.recover(link, " ALICE", PW), { team, entry });
  assert.deepEqual(a.srv.routes().slice(1), ["recover/begin", "recover", "accept"]);
  const [begin, rec, acc] = a.srv.log.slice(1);
  const nh = await nameHashOf(APP, team, "alice"), D = await pubOfD(b.store, team);
  assert.deepEqual(begin!.body, { team, q, nameHash: nh });
  assert.deepEqual(Object.keys(rec!.body), ["team", "q", "nameHash", "kauth"]);
  assert.deepEqual([begin!.k, rec!.k, acc!.k], [D, D, D], "all three signed by the fresh D");
  assert.deepEqual(Object.keys(acc!.body), ["add"]);
  assert.deepEqual([acc!.body.add.key, acc!.body.add.signer, acc!.body.add.role], [D, [...a.srv.members.values()][0]!.rpub, "child"]);
  assert.ok(b.store.kept.has(await deviceLabel(APP, team, entry)));
  assert.equal(b.store.kept.size, 1);
  assert.equal((await b.dev.me(team)).entry, entry);
});

test("recover (provider): the nonce is recover over the QR's q and D; a wrong kind is refused before the proof is asked; a wrong password keeps no key", async () => {
  const a = device();
  const { team } = await a.dev.create("alice", google("sub-9"));
  const link = openIn(a.srv, team), q = parseTeamLink(link)!.q;
  const b = device(a.srv), asked: string[] = [];
  await b.dev.recover(link, "alice", google("sub-9", asked));
  assert.equal(asked[0], b64u(sha("lbt1|recover|" + q + "|" + (await pubOfD(b.store, team)))));
  const c = device(a.srv);
  assert.equal(await err(c.dev.recover(link, "alice", PW)), "recover_failed", "begin says google, a password is no answer");
  assert.equal(a.srv.routes().at(-1), "recover/begin", "no proof was sent");
  assert.equal(await err(c.dev.recover(link, "alice", google("other-sub"))), "recover_failed");
  assert.equal(c.store.kept.size, 0);
  const p = device(), pa = await p.dev.create("pat", PW), pl = openIn(p.srv, pa.team), p2 = device(p.srv);
  assert.equal(await err(p2.dev.recover(pl, "pat", "wrong password")), "recover_failed");
  assert.equal(p2.store.kept.size, 0);
});

test("recover: R's scalar buffers are zeroed after use (create, join, recover, rekey)", async () => {
  const seen: { view: Uint8Array; copy: Buffer }[] = [], opened: { ab: ArrayBuffer; copy?: Buffer }[] = [];
  const enc = crypto.subtle.encrypt.bind(crypto.subtle), dec = crypto.subtle.decrypt.bind(crypto.subtle);
  mock.method(crypto.subtle, "encrypt", (alg: any, key: any, data: any) => { if (data.byteLength === 32) seen.push({ view: data, copy: Buffer.from(data) }); return enc(alg, key, data); });
  mock.method(crypto.subtle, "decrypt", async (alg: any, key: any, data: any) => { const ab = (await dec(alg, key, data)) as ArrayBuffer; opened.push({ ab, copy: Buffer.from(new Uint8Array(ab)) }); return ab; });
  try {
    const a = device();
    const { team } = await a.dev.create("alice", PW);
    assert.equal(seen.length, 1);
    await a.dev.rekey(team, "another password");
    assert.equal(seen.length, 2);
    await device(a.srv).dev.recover(openIn(a.srv, team), "alice", "another password");
    assert.equal(opened.length, 1);
  } finally { mock.restoreAll(); }
  for (const s of seen) { assert.ok(s.copy.some((x) => x !== 0), "it was a real scalar"); assert.ok(s.view.every((x) => x === 0), "and it is zero now"); }
  for (const s of opened) { assert.ok(s.copy!.some((x) => x !== 0)); assert.ok(new Uint8Array(s.ab).every((x) => x === 0)); }
});

test("rekey and cancelRecovery: signed by this device's own D, the add of D signed by the new R, new v and blob; the provider nonce is the request's n", async () => {
  const a = device();
  const { team } = await a.dev.create("alice", PW);
  const first = a.srv.log[0]!.body, D = await pubOfD(a.store, team);
  await a.dev.rekey(team, "another password");
  const r = a.srv.log.at(-1)!;
  assert.deepEqual([r.route, r.k], ["rekey", D]);
  assert.deepEqual(Object.keys(r.body), ["add", "kind", "v", "kauth", "rblob"]);
  assert.deepEqual([r.body.add.key, r.body.add.signer !== first.add.signer, r.body.v !== first.v, r.body.rblob !== first.rblob], [D, true, true, true]);
  assert.equal(await err(device(a.srv).dev.recover(openIn(a.srv, team), "alice", PW)), "recover_failed", "the old password is gone");
  await device(a.srv).dev.recover(openIn(a.srv, team), "alice", "another password");
  for (const [op, call] of [["cancel", (p: TeamProof) => a.dev.cancelRecovery(team, p)], ["rekey", (p: TeamProof) => a.dev.rekey(team, p)]] as const) {
    const asked: string[] = [];
    await call(google("sub-r", asked));
    const c = a.srv.log.at(-1)!;
    assert.equal(c.route, op === "cancel" ? "cancel-recovery" : "rekey");
    assert.equal(asked[0], b64u(sha("lbt1|" + op + "|" + c.n + "|" + D)), op);
    assert.equal(c.body.kind, "google");
  }
  assert.equal(await err(device(a.srv).dev.cancelRecovery(team, PW)), "not_member");
});

test("invite, revokeInvite, listInvites, setRole, remove, me, leave: each a signed request of the documented body; leave drops the key", async () => {
  const a = device();
  const { team, entry } = await a.dev.create("alice", PW);
  const D = await pubOfD(a.store, team);
  assert.deepEqual(await a.dev.invite(team), { id: "i1", team, secret: "s" });
  await a.dev.revokeInvite(team, "i1");
  assert.equal((await a.dev.listInvites(team))[0]!.id, "i1");
  await a.dev.setRole(team, "m1", "administrator");
  await a.dev.remove(team, "m1");
  assert.equal((await a.dev.me(team)).entry, entry);
  const calls = a.srv.log.slice(1);
  assert.deepEqual(calls.map((c) => [c.route, c.body, c.k]), [["invite", {}, D], ["invite/revoke", { id: "i1" }, D], ["invite/list", {}, D], ["role", { member: "m1", role: "administrator" }, D], ["remove", { member: "m1" }, D], ["me", {}, D]]);
  assert.equal(await a.dev.leave(team), true, "the last member leaving deletes the team");
  assert.equal(a.srv.log.at(-1)!.route, "leave");
  assert.equal(a.store.kept.size, 0);
  assert.equal(await err(a.dev.invite(team)), "not_member");
  const b = device(), tb = await b.dev.create("bob", PW), c = device(b.srv);
  await c.dev.join(openIn(b.srv, tb.team), "carol", PW);
  assert.equal(await c.dev.leave(tb.team), false, "a member leaving: {}");
  assert.equal(c.store.kept.size, 0);
  assert.equal(b.store.kept.size, 1);
  b.srv.refuse.set("remove", { status: 403, error: "not_allowed" });
  assert.equal(await err(b.dev.remove(tb.team, "x")), "not_allowed");
});

test("deleteTeam posts team/delete {} signed by the representative's key and wipes the local key and data keys", async () => {
  const a = device();
  const { team } = await a.dev.create("alice", PW);
  await a.dev.dataKeys(team);
  assert.equal(await a.dev.deleteTeam(team), true);
  const c = a.srv.log.at(-1)!;
  assert.deepEqual([c.route, c.body, c.signed], ["delete", {}, true]);
  assert.equal(a.store.kept.size, 0);
  assert.equal(await err(a.dev.seal(team, "c", new Uint8Array(1))), "no_data_key");
  assert.equal(await err(a.dev.deleteTeam(team)), "not_member");
  const b = device(), tb = await b.dev.create("bob", PW), m = device(b.srv);
  await m.dev.join(openIn(b.srv, tb.team), "carol", PW);
  assert.equal(await err(m.dev.deleteTeam(tb.team)), "not_allowed");
  assert.equal(m.store.kept.size, 1, "a refused delete keeps the key");
});

test("forget drops this device's key and data keys of one team with no network call, keeps the other teams, and is a no-op without a key", async () => {
  const srv = server();
  const a = device(srv), b = device(srv);
  const ta = await a.dev.create("alice", PW), tb = await a.dev.create("alice2", PW);
  await a.dev.dataKeys(ta.team);
  await a.store.put("pending", { team: ta.team, entry: "" } as never);
  const calls = srv.log.length;
  await a.dev.forget(ta.team);
  assert.equal(srv.log.length, calls, "no request");
  assert.equal(await a.store.find(ta.team), undefined);
  assert.equal(await a.store.get("pending"), undefined);
  assert.ok(await a.store.find(tb.team), "the other team's key stays");
  assert.equal(await err(a.dev.seal(ta.team, "c", new Uint8Array(1))), "no_data_key");
  await a.dev.forget(ta.team);
  await b.dev.forget("none");
});

test("SEC-293: a dataKeys answer overtaken by a wipe or forget is not kept, and answers no version", async () => {
  const k1 = b64u(new Uint8Array(32).fill(1));
  for (const end of ["wipeAll", "wipeTeam", "forget"] as const) {
    const a = device(server({ dk: [{ n: 1, key: k1 }] }));
    const { team } = await a.dev.create("alice", PW);
    assert.deepEqual(await a.dev.dataKeys(team), [1]);
    a.dev.wipe(); // cold start for the overtaken call
    const running = a.dev.dataKeys(team);
    if (end === "forget") await a.dev.forget(team);
    else a.dev.wipe(end === "wipeTeam" ? team : undefined);
    if (end === "forget") await running.then((v) => assert.deepEqual(v, []), (e) => assert.equal((e as BrowserError).code, "not_member"));
    else assert.deepEqual(await running, [], end);
    await assert.rejects(a.dev.seal(team, "c", new Uint8Array(1)), (e: unknown) => (e as BrowserError).code === "no_data_key");
  }
});

test("dataKeys, seal, open, reseal and wipe: lbd1 under the current version, kept in memory only and zeroed", async () => {
  const k1 = b64u(new Uint8Array(32).fill(1)), k2 = b64u(new Uint8Array(32).fill(2));
  const a = device(server({ dk: [{ n: 1, key: k1 }] }));
  const { team } = await a.dev.create("alice", PW);
  assert.equal(await err(a.dev.seal(team, "r", new Uint8Array(1))), "no_data_key");
  const raw: { view: Uint8Array; copy: Buffer }[] = [];
  const imp = crypto.subtle.importKey.bind(crypto.subtle);
  mock.method(crypto.subtle, "importKey", (f: any, data: any, ...rest: any[]) => { if (f === "raw" && data.byteLength === 32) raw.push({ view: data, copy: Buffer.from(data) }); return (imp as any)(f, data, ...rest); });
  try {
    assert.deepEqual(await a.dev.dataKeys(team), [1]);
    const r1 = await a.dev.seal(team, "rec-1", Buffer.from("hello"));
    assert.equal(recordVersion(r1), 1);
    assert.equal(Buffer.from(await a.dev.open(team, "rec-1", r1)).toString(), "hello");
    assert.equal(await err(a.dev.open(team, "rec-2", r1)), "blob_invalid");
    a.srv.dk.list = [{ n: 1, key: k1 }, { n: 2, key: k2 }];
    assert.deepEqual(await a.dev.dataKeys(team), [1, 2]);
    assert.equal(Buffer.from(await a.dev.open(team, "rec-1", r1)).toString(), "hello", "an older version still opens");
    const r2 = await a.dev.reseal(team, "rec-1", r1);
    assert.equal(recordVersion(r2), 2);
    assert.equal(Buffer.from(await a.dev.open(team, "rec-1", r2)).toString(), "hello");
    a.dev.wipe();
  } finally { mock.restoreAll(); }
  assert.ok(raw.length > 0);
  for (const s of raw) assert.ok(s.copy.some((x) => x !== 0) && s.view.every((x) => x === 0), "every key buffer is zero after wipe");
  assert.equal(await err(a.dev.seal(team, "rec-1", new Uint8Array(1))), "no_data_key");
  a.srv.dk.list = [{ n: 1, key: "short" }];
  assert.equal(await err(a.dev.dataKeys(team)), "bad_response");
});

test("verifyUntil: good; a signer that is not a representative key; a bad signature; a tampered until; a high s; none", async () => {
  const u = V.until, st = { until: u.until, issued: u.issued, signer: u.signer, s: u.s };
  const a = device(), { team } = await a.dev.create("alice", PW);
  const ok = (until: any, reps: string[], t = V.team) => a.dev.verifyUntil(t, { until, representativeKeys: reps });
  assert.equal(await ok(st, [u.signer]), true);
  assert.equal(await ok(st, [V.R.pub]), false, "wrong signer");
  assert.equal(await ok({ ...st, s: V.add.s }, [u.signer]), false, "bad signature");
  assert.equal(await ok({ ...st, until: st.until + 1 }, [u.signer]), false, "tampered until");
  assert.equal(await ok(st, [u.signer], team), false, "another team");
  const high = Buffer.from(u.s, "base64url");
  high.set(Buffer.from((N - BigInt("0x" + high.subarray(32).toString("hex"))).toString(16).padStart(64, "0"), "hex"), 32);
  assert.equal(await ok({ ...st, s: high.toString("base64url") }, [u.signer]), false, "high s");
  assert.equal(await ok({ ...st, s: u.s + "=" }, [u.signer]), false, "not canonical");
  assert.equal(await ok(null, [u.signer]), false);
});

// ---- InvitePage and the stores

test("InvitePage: team/qr unsigned now and every 5 minutes, the lbt1 link and its QR, continueLink, stop", async () => {
  mock.timers.enable({ apis: ["setInterval"] });
  try {
    const srv = server(), got: J[] = [], errors: string[] = [];
    const team = b64u(new Uint8Array(16).fill(5));
    const page = new InvitePage({ appId: APP, teamUrl: TEAM_URL, team, invite: "secret-ok", fetch: srv.fetch, onQr: (q) => got.push(q), onError: (c) => errors.push(c) });
    assert.equal(page.continueLink(), undefined);
    await page.start();
    assert.equal(got.length, 1);
    assert.deepEqual(srv.log[0]!.body, { team, invite: "secret-ok" });
    assert.equal(srv.log[0]!.signed, false);
    assert.deepEqual(parseTeamLink(got[0]!.link)!.team, team);
    assert.ok(got[0]!.link.startsWith(JOIN + APP + "#lbt1:"));
    assert.ok(got[0]!.svg.startsWith("<svg"));
    assert.equal(typeof got[0]!.exp, "number");
    assert.equal(page.continueLink(), got[0]!.link);
    mock.timers.tick(299_999); await tick();
    assert.equal(got.length, 1);
    mock.timers.tick(1); await tick();
    assert.equal(got.length, 2);
    assert.notEqual(got[1]!.link, got[0]!.link);
    assert.equal(page.continueLink(), got[1]!.link);
    srv.refuse.set("qr", { status: 429, error: "too_many_attempts" });
    mock.timers.tick(300_000); await tick();
    assert.deepEqual(errors, ["too_many_attempts"]);
    page.stop();
    srv.refuse.clear();
    mock.timers.tick(900_000); await tick();
    assert.equal(srv.log.length, 3, "no call after stop");
    assert.equal(await err(new InvitePage({ appId: APP, teamUrl: TEAM_URL, team, invite: "revoked", fetch: srv.fetch, onQr: () => {} }).start()), "invite_invalid");
  } finally { mock.timers.reset(); }
});

test("IndexedDbTeamKeyStore: database login-billing-team:<appId>, one record per label, the pending slot is never found", async () => {
  const dbs = fakeIndexedDb();
  try {
    const st = new IndexedDbTeamKeyStore(APP), pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    await st.put("pending", { pair, team: "t1", entry: "", nameHash: "h" });
    assert.equal(await st.find("t1"), undefined);
    await st.put("l1", { pair, team: "t1", entry: "e1", nameHash: "h" });
    await st.put("l2", { pair, team: "t2", entry: "e2", nameHash: "h" });
    assert.deepEqual([...dbs.keys()], ["login-billing-team:" + APP]);
    assert.equal((await st.find("t1"))!.entry, "e1");
    assert.equal((await st.get("l2"))!.team, "t2");
    await st.delete("l1");
    assert.equal(await st.find("t1"), undefined);
    assert.equal(await st.get("nope"), undefined);
  } finally { delete (globalThis as J).indexedDB; }
});

test("recover with removeOthers: after keys/accept (signed by D) the fresh R signs keys/others; without it nothing is asked; the device is in either way", async () => {
  const a = device();
  const { team, entry } = await a.dev.create("alice", PW);
  const link = openIn(a.srv, team);
  const plain = device(a.srv);
  await plain.dev.recover(link, "alice", PW);
  assert.deepEqual(a.srv.routes().slice(1), ["recover/begin", "recover", "accept"]);
  const b = device(a.srv);
  assert.deepEqual(await b.dev.recover(link, "alice", PW, true), { team, entry });
  assert.deepEqual(a.srv.routes().slice(-4), ["recover/begin", "recover", "accept", "others"]);
  const [, , acc, oth] = a.srv.log.slice(-4);
  const rpub = [...a.srv.members.values()][0]!.rpub;
  assert.equal(oth!.k, rpub, "keys/others is signed by R, not by D");
  assert.notEqual(oth!.k, acc!.k);
  assert.ok(b.store.kept.has(await deviceLabel(APP, team, entry)), "adopted");
  assert.equal((await b.dev.me(team)).entry, entry);
});


// ---- 1.67: the same-tab provider redirect (no popup)

const ROPT = (provider: "google" | "apple" = "google") => ({ provider, clientId: "web-id", redirectUri: "https://app.example.com/login" });
function deviceR(srv = server(), store = new SpyStore()) {
  const host = fakeHost();
  return { srv, store, host, dev: new TeamDevice(APP, store, { teamUrl: TEAM_URL, keysUrl: KEYS_URL, fetch: srv.fetch, redirect: host }) };
}
/** The provider sends the person back with a token for the nonce the page asked with. */
const comeBack = (h: FakeHost, sub: string) => giveToken(h, jwt({ nonce: askedUrl(h).get("nonce"), sub }));

test("redirect create (provider): start leaves for the provider with the nonce of create over the request's n and D; the pending D waits; finishRedirect makes the same call as create and adopts D", async () => {
  const { srv, store, host, dev } = deviceR();
  await dev.startCreate("alice", ROPT());
  assert.equal(srv.log.length, 0, "nothing is sent before the trip");
  assert.deepEqual(store.kept.has("pending"), true);
  assert.equal(host.assigned.length, 1);
  const rec = JSON.parse(host.store.get("login-billing:team-web:" + APP)!);
  assert.deepEqual(Object.keys(rec).sort(), ["at", "clientId", "key", "kind", "n", "nameHash", "nonce", "op", "provider", "redirectUri", "state", "team", "v"].sort(), "ids and hashes only: no name, no token");
  comeBack(host, "sub-1");
  const r = await dev.finishRedirect();
  const c = srv.log[0]!;
  assert.equal(askedUrl(host).get("nonce"), b64u(sha("lbt1|create|" + c.n + "|" + c.k)));
  assert.deepEqual(Object.keys(c.body), ["team", "add", "nameHash", "kind", "v", "token", "rblob"]);
  assert.deepEqual(r, { op: "create", team: c.body.team, entry: [...srv.members.values()][0]!.entry, role: "representative" });
  assert.deepEqual([...store.kept.keys()], [await deviceLabel(APP, c.body.team, (r as { entry: string }).entry)], "the pending slot is empty again, D is adopted");
  const kenc = sha("lbt1/k|" + APP + "|" + c.body.v + "|google:sub-1");
  assert.equal((await gcmOpen(kenc, "lbt1/r|" + APP + "|" + c.body.team + "|" + c.body.add.signer, unb(c.body.rblob))).length, 32);
  assert.deepEqual([host.store.size, host.location.hash, host.replaced], [0, "", ["/login"]]);
  assert.equal(await dev.finishRedirect(), undefined, "spent");
});

test("redirect join and recover (provider, Apple): q from the link; recover/begin happens before the trip and the proof and recover after it", async () => {
  const a = deviceR();
  await a.dev.startCreate("alice", ROPT("apple"));
  assert.ok(askedUrl(a.host).has("nonce") && a.host.assigned[0]!.includes("response_type=code%20id_token"));
  comeBack(a.host, "sub-a");
  const { team } = (await a.dev.finishRedirect())!;
  const link = openIn(a.srv, team), q = parseTeamLink(link)!.q;

  const b = deviceR(a.srv);
  await b.dev.startJoin(link, "bob", ROPT("apple"));
  comeBack(b.host, "sub-b");
  const joined = (await b.dev.finishRedirect())!;
  assert.deepEqual([joined.op, joined.team, (joined as { role: string }).role], ["join", team, "member"]);
  const jc = a.srv.log.at(-1)!;
  assert.equal(jc.route, "join");
  assert.equal(askedUrl(b.host).get("nonce"), b64u(sha("lbt1|join|" + q + "|" + jc.k)));

  const c = deviceR(a.srv);
  const link2 = openIn(a.srv, team);
  await c.dev.startRecover(link2, "alice", ROPT("apple"));
  assert.equal(a.srv.routes().at(-1), "recover/begin", "begin was asked before the trip, no proof sent");
  comeBack(c.host, "sub-a");
  const rec = (await c.dev.finishRedirect())!;
  assert.deepEqual([rec.op, rec.team], ["recover", team]);
  assert.equal(a.srv.routes().slice(-2).join(), "recover,accept");
  assert.equal(c.store.kept.size, 1);
  assert.equal(askedUrl(c.host).get("nonce"), b64u(sha("lbt1|recover|" + parseTeamLink(link2)!.q + "|" + (await pubOfD(c.store, team)))));
});

test("redirect recover: a wrong kind is refused at the start (no trip, no pending key); a wrong account is refused after it and keeps no key", async () => {
  const a = deviceR();
  await a.dev.startCreate("alice", ROPT());
  comeBack(a.host, "sub-9");
  const { team } = (await a.dev.finishRedirect())!;
  const link = openIn(a.srv, team);
  const b = deviceR(a.srv);
  assert.equal(await err(b.dev.startRecover(link, "alice", ROPT("apple"))), "recover_failed", "begin says google");
  assert.deepEqual([b.host.assigned.length, b.host.store.size, b.store.kept.size], [0, 0, 0]);
  await b.dev.startRecover(link, "alice", ROPT("google"));
  comeBack(b.host, "other-sub");
  assert.equal(await err(b.dev.finishRedirect()), "recover_failed");
  assert.equal(b.store.kept.size, 0);
});

test("redirect rekey and cancelRecovery: signed by this device's own D, the provider nonce is the request's n", async () => {
  const a = deviceR();
  await a.dev.startCreate("alice", ROPT());
  comeBack(a.host, "sub-1");
  const { team } = (await a.dev.finishRedirect())!;
  const D = await pubOfD(a.store, team);
  for (const [start, route, op] of [["startRekey", "rekey", "rekey"], ["startCancelRecovery", "cancel-recovery", "cancel"]] as const) {
    await a.dev[start](team, ROPT());
    comeBack(a.host, "sub-1");
    const r = (await a.dev.finishRedirect())!;
    const c = a.srv.log.at(-1)!;
    assert.deepEqual([c.route, c.k, r.op, r.team], [route, D, op, team]);
    assert.equal(askedUrl(a.host).get("nonce"), b64u(sha("lbt1|" + op + "|" + c.n + "|" + D)));
    assert.deepEqual(Object.keys(c.body), ["add", "kind", "v", "token", "rblob"]);
  }
  const stranger = deviceR(a.srv);
  assert.equal(await err(stranger.dev.startRekey(team, ROPT())), "not_member");
});

test("redirect: Back from the provider drops the pending D and the record; a refused return and a cross-origin address leave no pending D either", async () => {
  const { srv, store, host, dev } = deviceR();
  await dev.startCreate("alice", ROPT());
  assert.ok(store.kept.has("pending"));
  assert.equal(await dev.finishRedirect(), undefined);
  assert.deepEqual([store.kept.size, host.store.size, srv.log.length], [0, 0, 0]);
  await dev.startCreate("alice", ROPT());
  host.location.hash = "#id_token=a.b.c&state=OTHER";
  assert.equal(await err(dev.finishRedirect()), "state_mismatch");
  assert.deepEqual([store.kept.size, host.store.size, host.location.hash], [0, 0, ""]);
  await dev.startCreate("alice", ROPT());
  host.location.hash = "#error=access_denied&state=" + askedUrl(host).get("state");
  assert.equal(await err(dev.finishRedirect()), "sign_in_cancelled");
  assert.equal(store.kept.size, 0);
  const n = host.assigned.length;
  assert.equal(await err(dev.startCreate("alice", { ...ROPT(), redirectUri: "https://evil.example.com/login" })), "redirect_uri_invalid");
  assert.equal(await err(dev.startCreate("", ROPT())), "name_invalid");
  assert.equal(await err(dev.startJoin("https://x/#lbt1:bad", "alice", ROPT())), "link_invalid");
  assert.equal(await err(dev.startCreate("alice", { ...ROPT(), provider: "github" as "google" })), "provider_invalid");
  assert.deepEqual([store.kept.size, host.store.size, host.assigned.length], [0, 0, n]);
  assert.equal(await dev.finishRedirect(), undefined, "nothing to finish");
});

test("redirect: a refusal of the server after the trip clears the pending D, and a failed finish does not adopt", async () => {
  const { srv, store, host, dev } = deviceR();
  srv.refuse.set("create", { status: 409, error: "name_taken" });
  await dev.startCreate("alice", ROPT());
  comeBack(host, "sub-1");
  assert.equal(await err(dev.finishRedirect()), "name_taken");
  assert.equal(store.kept.size, 0);
});


// ---- 0.30.1 hardening: the URLs a team device is given, and the origin it signs for

test("the team and keys URLs must be https (http only for localhost); header() answers undefined for another origin or a text that is no URL", async () => {
  const srv = server();
  const make = (teamUrl: string, keysUrl: string) => new TeamDevice(APP, new SpyStore(), { teamUrl, keysUrl, fetch: srv.fetch });
  assert.throws(() => make("http://api.example.com/p/team/", KEYS_URL), (e: unknown) => e instanceof BrowserError && e.code === "url_invalid");
  assert.throws(() => make(TEAM_URL, "http://api.example.com/p/keys/"), (e: unknown) => e instanceof BrowserError && e.code === "url_invalid");
  assert.throws(() => new InvitePage({ appId: APP, teamUrl: "http://api.example.com/p/team/", team: "t", invite: "i", onQr: () => {} }), (e: unknown) => e instanceof BrowserError && e.code === "url_invalid");
  make("http://localhost:8787/p/team/", "http://localhost:8787/p/keys/");
  const { dev } = device();
  const { team } = await dev.create("alice", PW);
  assert.equal(await dev.header(team, "POST", TEAM_URL + "x", "{}") !== undefined, true);
  assert.equal(await dev.header(team, "POST", "https://evil.example.com/p/team/x", "{}"), undefined);
  assert.equal(await dev.header(team, "POST", "not a url", "{}"), undefined);
});

test("self-only link (1.77): authorizeReplacement without a key sends the team only; recover and startRecover take lbs1, join and startJoin refuse it", async () => {
  const a = deviceR();
  await a.dev.startCreate("alice", ROPT());
  comeBack(a.host, "sub-a");
  const { team } = (await a.dev.finishRedirect())!;
  const reference = b64u(crypto.getRandomValues(new Uint8Array(16)));
  const own = "https://app.example.com/add#lbs1:" + team + "." + reference;
  const made: J[] = [];
  const authorizing = new TeamDevice(APP, a.store, { teamUrl: TEAM_URL, keysUrl: KEYS_URL, fetch: (async (_u: string, init: RequestInit) => { made.push(JSON.parse(init.body as string)); return new Response(JSON.stringify({ replacement: reference })); }) as unknown as typeof fetch });
  assert.equal(await authorizing.authorizeReplacement(team), reference);
  assert.deepEqual(made, [{ team }]);

  const b = deviceR(a.srv);
  assert.equal(await err(b.dev.join(own, "alice", PW)), "link_invalid");
  assert.equal(await err(b.dev.startJoin(own, "alice", ROPT())), "link_invalid");
  assert.equal(b.store.kept.size, 0);
  await b.dev.startRecover(own, "alice", ROPT());
  assert.deepEqual(a.srv.log.at(-1)!.body.replacement, reference);
  comeBack(b.host, "sub-a");
  assert.equal((await b.dev.finishRedirect())!.op, "recover");
  assert.equal(a.srv.log.at(-2)!.body.replacement, reference);
  assert.equal(askedUrl(b.host).get("nonce"), b64u(sha("lbt1|recover|" + reference + "|" + (await pubOfD(b.store, team)))));

  const c = device(a.srv);
  await c.dev.recover(own, "alice", google("sub-a"));
  assert.deepEqual(Object.keys(a.srv.log.at(-2)!.body), ["team", "replacement", "nameHash", "token"]);
});

// ---- contract 1.79: one key per team on a device

/** A device that holds two members' keys of one team, as 0.32.1 and earlier left it, and one key of another team. */
async function twoKeys(store = new SpyStore()) {
  const a = device(server(), store);
  const { team } = await a.dev.create("alice", PW);
  const other = await a.dev.create("carol", PW);
  const bob = device(a.srv);
  await bob.dev.join(openIn(a.srv, team), "bob", PW);
  const [label, key] = [...bob.store.kept][0]!;
  await a.store.put(label, key);
  assert.equal((await store.labels(team)).length, 2);
  return { ...a, team, other: other.team, bobKey: label };
}

test("1.79: forget, leave and deleteTeam delete every key of the team and keep the other teams'", async () => {
  for (const end of ["forget", "leave", "deleteTeam"] as const) {
    const a = await twoKeys();
    await a.dev[end](a.team);
    assert.deepEqual(await a.store.labels(a.team), [], end);
    assert.equal((await a.store.labels(a.other)).length, 1, end);
  }
});

test("1.79: a new entry into a team replaces the older key, a re-recovery keeps the new one, and a failed removal does not fail the entry", async () => {
  const a = device();
  const { team } = await a.dev.create("alice", PW);
  await a.dev.join(openIn(a.srv, team), "bob", PW);
  assert.equal((await a.store.labels(team)).length, 1);
  await a.dev.recover(openIn(a.srv, team), "bob", PW);
  const kept = await a.store.labels(team);
  assert.equal(kept.length, 1);
  assert.equal((await a.dev.me(team)).entry, (await a.store.find(team))!.entry);
  a.store.delete = async () => { throw new Error("store"); };
  await a.dev.join(openIn(a.srv, team), "dave", PW);
  assert.equal((await a.store.labels(team)).length, 2);
});

test("1.79: a failed deletion throws with the data keys zeroed and calling again finishes; a repeated leave never ends the other membership", async () => {
  for (const end of ["forget", "leave"] as const) {
    const a = await twoKeys();
    await a.dev.dataKeys(a.team);
    const real = a.store.delete.bind(a.store);
    a.store.delete = async (label) => { if (label === a.bobKey) throw new Error("store"); await real(label); };
    await assert.rejects(a.dev[end](a.team), /store/);
    assert.equal(await err(a.dev.seal(a.team, "c", new Uint8Array(1))), "no_data_key");
    if (end === "leave") {
      const members = a.srv.members.size;
      // the signing key stays until the others went, so the server refuses the repeat
      assert.equal(await err(a.dev.leave(a.team)), "not_signed_in");
      assert.equal(a.srv.members.size, members);
    }
    a.store.delete = real;
    await a.dev.forget(a.team);
    assert.deepEqual(await a.store.labels(a.team), []);
  }
});
