import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { createHash, createPublicKey, sign, verify } from "node:crypto";
import { createKeyholes, MemoryKeyholeStore, KeyholeError } from "../server/index.js";
import { BrowserDevice, BrowserError, IndexedDbKeyStore, MemoryKeyStore, type BrowserDeviceOptions, type KeyStore, type Provider } from "./index.js";
import { asked as askedUrl, fakeHost, fakeIndexedDb, giveToken, type FakeHost } from "./host.test.js";
import { browserHost } from "./signin.js";

const APP = "dev.example.app";
const ORIGIN = "https://api.example.com";
const KEYS = ORIGIN + "/p/keys/";
const V = JSON.parse(readFileSync(new URL("../../../vectors/browser/cases.json", import.meta.url), "utf8")) as { cases: { name: string; qr: string; ok: boolean; id?: string; key?: string; provider?: string; exp?: string; s?: string; token?: string }[] };

const b64u = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const part = (o: unknown) => Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url");
/** A JWT of the shape the phone reads: header.payload.signature, the payload holding the nonce and the subject. */
const jwt = (claims: Record<string, unknown>) => [part({ alg: "RS256", kid: "k1" }), part({ iss: "https://accounts.google.com", aud: "web", exp: 4_000_000_000, ...claims }), part("sig")].join(".");
const nonceOf = (id: string, key: string) => createHash("sha256").update("lbw1|" + id + "|" + key).digest("base64url");

/** The server side of me and leave: the library's keyholes behind a fetch. */
function world() {
  const store = new MemoryKeyholeStore();
  const kh = createKeyholes({ appId: APP, origin: ORIGIN, store });
  const calls: string[] = [];
  const bodies: unknown[] = [];
  const fakeFetch = (async (input: string, init: RequestInit) => {
    const u = new URL(input);
    calls.push(u.pathname);
    bodies.push(JSON.parse(String(init.body)));
    const response = await kh.handle({ method: init.method!, path: u.pathname + u.search, headers: new Headers(init.headers), body: new TextEncoder().encode(init.body as string) });
    return response;
  }) as unknown as typeof fetch;
  const device = (store: KeyStore = new MemoryKeyStore()) => bdev(APP, store, { keysUrl: KEYS, fetch: fakeFetch });
  return { store, kh, calls, bodies, device, fetch: fakeFetch };
}

// ---- the same-tab redirect, played in a fake page (contract 1.67)

const hosts = new WeakMap<BrowserDevice, FakeHost>();
const hostOf = (d: BrowserDevice) => hosts.get(d)!;
/** A device on its own fake page (sessionStorage, location, address bar). */
function bdev(appId: string, store: KeyStore, options: BrowserDeviceOptions): BrowserDevice {
  const host = fakeHost();
  const d = new BrowserDevice(appId, store, { ...options, redirect: host });
  hosts.set(d, host);
  return d;
}
const OPT = (provider: Provider) => ({ provider, clientId: "web-id", redirectUri: "https://app.example.com/login" });
/** A subject (the token carries the nonce it was asked for) or a function making the token of a nonce. */
type Who = string | ((nonce: string) => string);
/** The provider sends the person back to the page: a token for the nonce the page asked with, and the state. */
function answerWith(dev: BrowserDevice, who: Who, asked?: string[]): void {
  const h = hostOf(dev), nonce = askedUrl(h).get("nonce")!;
  asked?.push(nonce);
  giveToken(h, typeof who === "string" ? jwt({ nonce, sub: who }) : who(nonce));
}
/** The whole trip of a QR: start, the provider's answer, finish; the second trip of an account switch is followed. */
async function request(dev: BrowserDevice, provider: Provider, who: Who, asked?: string[]) {
  await dev.startRequest(OPT(provider));
  for (let i = 0; i < 2; i++) {
    answerWith(dev, who, asked);
    const r = await dev.finishRequest();
    if (r) return r;
  }
  throw new Error("no QR after two trips");
}
const refusedWith = (c: string) => (e: unknown) => e instanceof BrowserError && e.code === c;

// ---- the lbw1 link, parsed by the rules of vectors/browser/cases.json

function parseLink(text: string) {
  const m = /^https:\/\/login-billing\.kitepon\.dev\/join\/([A-Za-z0-9._-]{1,128})#lbw1:(.*)$/.exec(text);
  if (!m) return undefined;
  const f = m[2]!.split(".");
  if (f.length < 6) return undefined;
  const [id, key, provider, exp, s] = f as [string, string, string, string, string];
  const token = f.slice(5).join(".");
  const canon = (s: string, n: number) => { const b = Buffer.from(s, "base64url"); return b.length === n && b.toString("base64url") === s; };
  if (!canon(id, 16) || !canon(key, 65) || (provider !== "google" && provider !== "apple") || !/^[1-9][0-9]{0,14}$/.test(exp) || !canon(s, 64)) return undefined;
  const raw = Buffer.from(key, "base64url");
  try { createPublicKey({ key: { kty: "EC", crv: "P-256", x: raw.subarray(1, 33).toString("base64url"), y: raw.subarray(33).toString("base64url") }, format: "jwk" }); } catch { return undefined; }
  if (raw[0] !== 4 || token.split(".").length !== 3 || token.split(".").some((p) => p === "")) return undefined;
  return { appId: m[1]!, id, key, provider, exp, s, token };
}

test("the shared vectors: the parser takes exactly the ok cases", () => {
  for (const c of V.cases) {
    const p = parseLink(c.qr);
    assert.equal(p !== undefined, c.ok, c.name);
    if (c.ok) assert.deepEqual([p!.id, p!.key, p!.provider, p!.exp, p!.s, p!.token], [c.id, c.key, c.provider, c.exp, c.s, c.token], c.name);
  }
});

test("startRequest and finishRequest build the join link of the app id with the six fields; the nonce is the SHA-256 of lbw1|id|key; the token is the one the provider gave", async () => {
  for (const provider of ["google", "apple"] as Provider[]) {
    const asked: string[] = [];
    const tokens: string[] = [];
    const dev = world().device();
    const r = await request(dev, provider, (nonce) => { const t = jwt({ nonce, sub: "s1" }); tokens.push(t); return t; }, asked);
    const p = parseLink(r.qr)!;
    assert.ok(p, "the link passes the shared rules");
    assert.deepEqual([p.appId, p.id, p.key, p.provider, p.token], [APP, r.id, (await dev.pub())!, provider, tokens[0]]);
    assert.equal(asked.length, 1);
    assert.equal(asked[0], nonceOf(r.id, p.key));
    assert.equal(Buffer.from(r.id, "base64url").length, 16);
    // the provider was asked in the same tab with the nonce of this id and key; Apple with code%20id_token, no scope
    const h = hostOf(dev), url = h.assigned[0]!;
    assert.equal(h.assigned.length, 1);
    assert.equal(new URL(url).searchParams.get("nonce"), nonceOf(r.id, p.key));
    assert.equal(url.startsWith(provider === "google" ? "https://accounts.google.com/o/oauth2/v2/auth?" : "https://appleid.apple.com/auth/authorize?"), true);
    if (provider === "apple") assert.ok(url.includes("response_type=code%20id_token") && !url.includes("scope"), url);
    // 1.59: the consent is the browser's own signature over its text, with an exp 10 minutes ahead
    assert.ok(Math.abs(Number(p.exp) - (Date.now() + 600_000)) < 5_000);
    const raw = Buffer.from(p.key, "base64url");
    const pub = createPublicKey({ key: { kty: "EC", crv: "P-256", x: raw.subarray(1, 33).toString("base64url"), y: raw.subarray(33).toString("base64url") }, format: "jwk" });
    assert.ok(verify("sha256", Buffer.from(["lbk1/admit-consent", APP, p.key, r.id, p.exp].join("/")), { key: pub, dsaEncoding: "ieee-p1363" }, Buffer.from(p.s, "base64url")));
    assert.ok(BigInt("0x" + Buffer.from(p.s, "base64url").subarray(32).toString("hex")) <= BigInt("0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8"), "low s");
    assert.ok(r.svg.startsWith("<svg "));
    // the return is spent: the fragment left the address, the record is gone, a second finish has nothing to do
    assert.deepEqual([h.replaced, h.location.hash, h.store.size], [["/login"], "", 0]);
    assert.equal(await dev.finishRequest(), undefined);
  }
});

test("startRequest refuses what the vectors refuse (an app id outside [A-Za-z0-9._-]{1,128}, another provider) and another origin's redirect address, before any key or record is made; finishRequest refuses a token without the nonce or a subject", async () => {
  const w = world();
  for (const bad of ["a/b", "a b", "", "x".repeat(129)]) {
    const d = bdev(bad, new MemoryKeyStore(), { keysUrl: KEYS });
    await assert.rejects(d.startRequest(OPT("google")), refusedWith("app_id_invalid"));
    assert.deepEqual([hostOf(d).store.size, hostOf(d).assigned.length], [0, 0]);
  }
  const d1 = w.device();
  await assert.rejects(d1.startRequest(OPT("github" as Provider)), refusedWith("provider_invalid"));
  await assert.rejects(d1.startRequest({ ...OPT("google"), redirectUri: "https://evil.example.com/login" }), refusedWith("redirect_uri_invalid"));
  await assert.rejects(d1.startRequest({ ...OPT("google"), redirectUri: "http://app.example.com/login" }), refusedWith("redirect_uri_invalid"));
  assert.deepEqual([hostOf(d1).store.size, hostOf(d1).assigned.length], [0, 0]);
  const store = new MemoryKeyStore();
  assert.equal(await store.getPending(), undefined);
  for (const claims of [(n: string) => ({ nonce: n + "x", sub: "s" }), (n: string) => ({ nonce: n }), (n: string) => ({ nonce: n, sub: "" })]) {
    const dev = w.device();
    await assert.rejects(request(dev, "google", (n) => jwt(claims(n))), refusedWith("token_invalid"));
    assert.equal(await dev.pub(), undefined, "nothing is kept");
    assert.deepEqual([hostOf(dev).location.hash, hostOf(dev).store.size], ["", 0], "the fragment is gone and the record is spent");
  }
  await assert.rejects(request(w.device(), "google", () => "a.b"), refusedWith("token_invalid"));
});

test("the pending key: a new key waits in the store across the trip and is not the active key until finishRequest; deleteKey drops both", async () => {
  const store = new MemoryKeyStore();
  const dev = world().device(store);
  await dev.startRequest(OPT("google"));
  assert.ok(await store.getPending());
  assert.equal(await store.get(), undefined);
  assert.equal(await dev.pub(), undefined, "pub() reports no key until finishRequest succeeds");
  answerWith(dev, "s1");
  await dev.finishRequest();
  assert.equal(await store.getPending(), undefined);
  assert.ok(await store.get());
  await dev.startRequest(OPT("google"));
  assert.equal(await store.getPending(), undefined, "the kept key is used: no pending key");
  const dev2 = world().device(store);
  await store.putPending(await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]));
  await dev2.deleteKey();
  assert.deepEqual([await store.get(), await store.getPending()], [undefined, undefined]);
});

test("Back from the provider: finishRequest answers undefined, the record and the pending key are dropped, the kept key stays; no return and no start is also undefined", async () => {
  const store = new MemoryKeyStore();
  const dev = world().device(store);
  assert.equal(await dev.finishRequest(), undefined);
  await dev.startRequest(OPT("google"));
  assert.ok(await store.getPending());
  assert.equal(await dev.finishRequest(), undefined);
  assert.deepEqual([await store.getPending(), hostOf(dev).store.size, hostOf(dev).replaced.length], [undefined, 0, 0]);
  await request(dev, "google", "s1");
  const k = await dev.pub();
  await dev.startRequest(OPT("google"));
  assert.equal(await dev.finishRequest(), undefined);
  assert.equal(await dev.pub(), k);
});

test("the return is refused when its state is not ours, or the provider cancelled or failed; the pending key goes and the old key stays", async () => {
  const dev = world().device();
  await request(dev, "google", "s1");
  const k = await dev.pub();
  const h = hostOf(dev);
  await dev.startRequest(OPT("google"));
  h.location.hash = "#id_token=" + jwt({ nonce: "x", sub: "s1" }) + "&state=OTHER";
  await assert.rejects(dev.finishRequest(), refusedWith("state_mismatch"));
  await dev.startRequest(OPT("google"));
  h.location.hash = "#error=access_denied&state=" + askedUrl(h).get("state");
  await assert.rejects(dev.finishRequest(), refusedWith("sign_in_cancelled"));
  assert.equal(await dev.pub(), k);
  // a fresh device: the cancelled trip leaves no pending key
  const store = new MemoryKeyStore();
  const fresh = world().device(store);
  await fresh.startRequest(OPT("apple"));
  hostOf(fresh).location.hash = "#error=user_cancelled_authorize&state=" + askedUrl(hostOf(fresh)).get("state");
  await assert.rejects(fresh.finishRequest(), refusedWith("sign_in_cancelled"));
  assert.deepEqual([await store.get(), await store.getPending()], [undefined, undefined]);
  // the id_token is read from the fragment only
  await fresh.startRequest(OPT("google"));
  hostOf(fresh).location.search = "?id_token=" + jwt({ nonce: "n", sub: "s" }) + "&state=" + askedUrl(hostOf(fresh)).get("state");
  assert.equal(await fresh.finishRequest(), undefined);
  assert.equal(await fresh.pub(), undefined);
});

// ---- the key and its signature

async function keptDevice() {
  const w = world();
  const dev = w.device();
  await request(dev, "google", "s1");
  const k = (await dev.pub())!;
  w.store.write({ set: [[k, { entry: "E", role: "child" }]], delete: [] });
  return { ...w, dev, k };
}

test("header(): the library's verify takes it (signature, low s, canonical b64u, the exact signed text); replayed it is key_replayed", async () => {
  const { dev, kh, k } = await keptDevice();
  const body = JSON.stringify({ a: 1 });
  const url = ORIGIN + "/p/keys/me?x=1";
  const h = await dev.header("post", url, body);
  const m = /^v1 k=([A-Za-z0-9_-]{87}) t=(\d+) n=([A-Za-z0-9_-]{22}) s=([A-Za-z0-9_-]{86})$/.exec(h)!;
  assert.ok(m, h);
  assert.equal(m[1], k);
  const req = { method: "POST", path: "/p/keys/me?x=1", headers: new Headers({ "login-billing-key": h }), body: new TextEncoder().encode(body) };
  assert.deepEqual(await kh.verify(req), { entry: "E", key: k, role: "child" });
  await assert.rejects(kh.verify(req), (e: unknown) => e instanceof KeyholeError && e.code === "key_replayed");
  // an independent check of the signed text of docs/keyholes.md (11.8)
  const text = ["lbk1", "req", APP, k, "POST", "/p/keys/me?x=1", createHash("sha256").update(body).digest("base64url"), ORIGIN, m[2], m[3]].join("\n");
  const raw = Buffer.from(k, "base64url");
  const pub = createPublicKey({ key: { kty: "EC", crv: "P-256", x: raw.subarray(1, 33).toString("base64url"), y: raw.subarray(33).toString("base64url") }, format: "jwk" });
  assert.ok(verify("sha256", Buffer.from(text), { key: pub, dsaEncoding: "ieee-p1363" }, Buffer.from(m[4]!, "base64url")));
  // another path or origin than the signed one is refused
  const h2 = await dev.header("POST", url, body);
  await assert.rejects(kh.verify({ ...req, path: "/p/keys/other", headers: new Headers({ "login-billing-key": h2 }) }), (e: unknown) => e instanceof KeyholeError && e.code === "key_invalid");
});

test("header(): every signature has a low s (the server refuses the twin), over many signatures; an empty body is the hash of nothing", async () => {
  const { dev, kh, k } = await keptDevice();
  for (let i = 0; i < 60; i++) {
    const h = await dev.header("GET", ORIGIN + "/p/keys/me");
    assert.equal((await kh.verify({ method: "GET", path: "/p/keys/me", headers: { "login-billing-key": h }, body: new Uint8Array() })).key, k, "signature " + i);
  }
});

test("header() with no key kept is no_key", async () => {
  await assert.rejects(world().device().header("GET", KEYS + "me"), (e: unknown) => e instanceof BrowserError && e.code === "no_key");
});

test("the private key is non-extractable and the key survives a StoredKey round trip (a structured clone, as IndexedDB stores it)", async () => {
  const store = new MemoryKeyStore();
  const w = world();
  const dev = w.device(store);
  await request(dev, "google", "s1");
  const kept = (await store.get())!;
  await assert.rejects(crypto.subtle.exportKey("pkcs8", kept.pair.privateKey));
  await assert.rejects(crypto.subtle.exportKey("jwk", kept.pair.privateKey));
  assert.equal(kept.pair.privateKey.extractable, false);
  const copy = new MemoryKeyStore();
  await copy.put(structuredClone(kept));
  const dev2 = w.device(copy);
  assert.equal(await dev2.pub(), await dev.pub());
  const k = (await dev2.pub())!;
  w.store.write({ set: [[k, { entry: "E", role: "child" }]], delete: [] });
  const h = await dev2.header("POST", KEYS + "me", "{}");
  assert.equal((await w.kh.verify({ method: "POST", path: "/p/keys/me", headers: { "login-billing-key": h }, body: new TextEncoder().encode("{}") })).key, k);
  // the stored record keeps no subject: the account is a hash
  assert.ok(!kept.account.includes("s1"));
});

// ---- the key per account

test("makeRequest for the same account twice keeps the key and takes a new id each time", async () => {
  const dev = world().device();
  const a = await request(dev, "google", "s1");
  const k = await dev.pub();
  const b = await request(dev, "google", "s1");
  assert.equal(await dev.pub(), k);
  assert.notEqual(a.id, b.id);
  assert.equal(parseLink(b.qr)!.key, k);
  assert.equal(await dev.forAccount("google", "s1"), k);
  assert.equal(await dev.forAccount("google", "s2"), undefined);
  assert.equal(await dev.forAccount("apple", "s1"), undefined);
});

test("makeRequest for another account: the old key leaves the server and is deleted, a new key signs in again", async () => {
  const w = world();
  const dev = w.device();
  const asked: string[] = [];
  await request(dev, "google", "s1");
  const old = (await dev.pub())!;
  w.store.write({ set: [[old, { entry: "E", role: "child" }]], delete: [] });
  const r = await request(dev, "google", "s2", asked);
  const now = (await dev.pub())!;
  assert.notEqual(now, old);
  assert.equal(asked.length, 2, "a second sign-in with the new key");
  assert.equal(hostOf(dev).assigned.length, 3, "first s1, then s2 with the old key, then s2 again with the new key (no loop)");
  assert.equal(asked[1], nonceOf(r.id, now));
  assert.deepEqual(w.calls, ["/p/keys/leave"]);
  assert.equal(w.store.keyhole(old), undefined, "the server forgot the old key");
  assert.equal(parseLink(r.qr)!.key, now);
  assert.equal(await dev.forAccount("google", "s2"), now);
  assert.equal(await dev.forAccount("google", "s1"), undefined);
});

test("0.31.13 F10: another account's leave goes on in the background: a stalled server never holds the new trip, and its answer removes the old keyhole", async () => {
  const w = world(), sent: RequestInit[] = [];
  let release = () => {};
  const gate = new Promise<void>((r) => { release = r; });
  const dev = bdev(APP, new MemoryKeyStore(), { keysUrl: KEYS, fetch: (async (u: string, init: RequestInit) => { sent.push(init); await gate; return w.fetch(u, init); }) as unknown as typeof fetch });
  await request(dev, "google", "s1");
  const old = (await dev.pub())!;
  await w.store.write({ set: [[old, { entry: "E1", role: "child" }]], delete: [] });
  await dev.startRequest(OPT("google"));
  answerWith(dev, "s2");
  let timer: NodeJS.Timeout | undefined;
  const finished = await Promise.race([dev.finishRequest(), new Promise((r) => { timer = setTimeout(() => r("held"), 500); })]);
  clearTimeout(timer);
  assert.equal(finished, undefined, "the trip waited for the server");
  assert.deepEqual([sent.length, sent[0]!.keepalive, sent[0]!.body, sent[0]!.signal instanceof AbortSignal], [1, true, "{}", true]);
  assert.notEqual(await w.store.keyhole(old), undefined);
  release();
  for (let i = 0; i < 100 && await w.store.keyhole(old); i++) await new Promise((r) => setTimeout(r, 10));
  assert.equal(await w.store.keyhole(old), undefined);
  assert.equal(sent.length, 1);
});

test("makeRequest for another account goes on when the old key could not leave (not admitted, or the server unreachable)", async () => {
  const w = world();
  const dev = w.device();
  await request(dev, "google", "s1");
  const old = await dev.pub();
  await request(dev, "google", "s2"); // the old key was in no entry: leave answered not_signed_in
  assert.notEqual(await dev.pub(), old);
  const down = bdev(APP, new MemoryKeyStore(), { keysUrl: KEYS, fetch: (async () => { throw new Error("offline"); }) as unknown as typeof fetch });
  await request(down, "apple", "a1");
  const k = await down.pub();
  await request(down, "apple", "a2");
  assert.notEqual(await down.pub(), k);
});

test("a failed sign-in keeps the old key and stores no new one", async () => {
  const dev = world().device();
  const cancel = () => { const h = hostOf(dev); h.location.hash = "#error=access_denied&state=" + askedUrl(h).get("state"); };
  await dev.startRequest(OPT("google"));
  cancel();
  await assert.rejects(dev.finishRequest(), refusedWith("sign_in_cancelled"));
  assert.equal(await dev.pub(), undefined);
  await request(dev, "google", "s1");
  const k = await dev.pub();
  await dev.startRequest(OPT("google"));
  cancel();
  await assert.rejects(dev.finishRequest());
  assert.equal(await dev.pub(), k);
});

// ---- admitted by a phone: me and leave

const HALF = BigInt("0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8");
async function signAdd(pair: CryptoKeyPair, parentPub: string, key: string, issued: number) {
  const text = ["lbk1", "add", APP, key, "child", String(issued), parentPub].join("\n");
  for (;;) {
    const s = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new TextEncoder().encode(text)));
    if (BigInt("0x" + Buffer.from(s.subarray(32)).toString("hex")) <= HALF) return { key, role: "child", issued, signer: parentPub, s: b64u(s) };
  }
}

test("me: not admitted is undefined; after a parent's admit it is the entry and child; after leave it is undefined again", async () => {
  const w = world();
  const dev = w.device();
  // the phone: a parent key of its own, in an entry
  const parent = w.device();
  await request(parent, "google", "p");
  const pair = (await (parent as unknown as { store: KeyStore }).store.get())!.pair;
  const pk = (await parent.pub())!;
  const call = async (d: BrowserDevice, route: string, body: unknown) => {
    const text = JSON.stringify(body), url = KEYS + route;
    return w.kh.handle({ method: "POST", path: "/p/keys/" + route, headers: { "login-billing-key": await d.header("POST", url, text) }, body: new TextEncoder().encode(text) });
  };
  const started = await (await call(parent, "start", { role: "parent" })).json() as { entry: string };

  const r = await request(dev, "google", "s1");
  assert.equal(await dev.me(), undefined);
  const { key, id, exp, s } = parseLink(r.qr)!;
  const add = await signAdd(pair, pk, key, Date.now());
  // 1.59: the phone carries the QR's consent unchanged
  const res = await call(parent, "admit", { add, consent: { id, exp: Number(exp), s } });
  assert.deepEqual([res.status, await res.json()], [200, { entry: started.entry, role: "child" }]);
  assert.deepEqual(await dev.me(), { entry: started.entry, role: "child" });
  await dev.leave();
  assert.equal(await dev.me(), undefined);
});

test("1.59: me and leave never follow a redirect (redirect \"error\"); a fetch that refuses one is request_failed's cause, not a followed answer", async () => {
  const seen: (RequestRedirect | undefined)[] = [];
  const dev = bdev(APP, new MemoryKeyStore(), { keysUrl: KEYS, fetch: (async (_u: string, init: RequestInit) => { seen.push(init.redirect); return new Response(JSON.stringify({}), { status: 200 }); }) as unknown as typeof fetch });
  await request(dev, "google", "s1");
  await dev.leave();
  await dev.me().catch(() => undefined);
  assert.deepEqual(seen, ["error", "error"]);
});

test("me and leave with no key kept are not_signed_in; a failed fetch is request_failed, a 2xx that says nothing is bad_response; a server refusal is thrown with its code", async () => {
  const w = world();
  await assert.rejects(w.device().me(), (e: unknown) => e instanceof BrowserError && e.code === "not_signed_in");
  await assert.rejects(w.device().leave(), (e: unknown) => e instanceof BrowserError && e.code === "not_signed_in");
  for (const [doFetch, code] of [[async () => { throw new TypeError("offline"); }, "request_failed"], [async () => new Response("{}", { status: 200 }), "bad_response"]] as const) {
    const bad = bdev(APP, new MemoryKeyStore(), { keysUrl: KEYS, fetch: doFetch as unknown as typeof fetch });
    await request(bad, "google", "s1");
    await assert.rejects(bad.me(), (e: unknown) => e instanceof BrowserError && e.code === code);
  }
  const dev = bdev(APP, new MemoryKeyStore(), { keysUrl: KEYS, fetch: (async () => new Response(JSON.stringify({ error: "time_off", now: 1 }), { status: 401 })) as unknown as typeof fetch });
  await request(dev, "google", "s1");
  await assert.rejects(dev.me(), (e: unknown) => e instanceof BrowserError && e.code === "time_off");
  await assert.rejects(dev.leave(), (e: unknown) => e instanceof BrowserError && e.code === "time_off");
});

test("IndexedDbKeyStore: database login-billing:<appId>, the active and the pending key apart; a failing IndexedDB is store_failed", async () => {
  const g = globalThis as unknown as { indexedDB?: unknown };
  const dbs = fakeIndexedDb();
  try {
    const st = new IndexedDbKeyStore(APP), pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    assert.equal(await st.get(), undefined);
    await st.putPending(pair);
    assert.equal(await st.get(), undefined);
    assert.equal((await st.getPending())!.privateKey, pair.privateKey);
    await st.put({ pair, account: "a" });
    await st.deletePending();
    assert.equal((await st.get())!.account, "a");
    assert.equal(await st.getPending(), undefined);
    await st.delete();
    assert.equal(await st.get(), undefined);
    assert.deepEqual([...dbs.keys()], ["login-billing:" + APP]);
    g.indexedDB = { open() { const r: { onerror?: () => void } = {}; queueMicrotask(() => r.onerror?.()); return r; } };
    await assert.rejects(st.get(), (e: unknown) => e instanceof BrowserError && e.code === "store_failed");
  } finally { delete g.indexedDB; }
});

test("browserHost: the page's sessionStorage and location, the address replaced without a new history entry", () => {
  const g = globalThis as unknown as { window?: unknown };
  const replaced: unknown[][] = [];
  const page = { sessionStorage: {}, location: {}, history: { replaceState: (...a: unknown[]) => { replaced.push(a); } } };
  g.window = page;
  try {
    const host = browserHost();
    assert.equal(host.storage, page.sessionStorage);
    assert.equal(host.location, page.location);
    host.replaceUrl("/login?x=1");
    assert.deepEqual(replaced, [[null, "", "/login?x=1"]]);
    assert.ok(Math.abs(host.now!() - Date.now()) < 1000);
  } finally { delete g.window; }
});

test("the web part imports nothing from node: and reaches the server part only through its public export", () => {
  const dir = new URL(".", import.meta.url);
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".js") && !n.endsWith(".test.js"))) {
    const text = readFileSync(new URL(f, dir), "utf8");
    assert.ok(!/from "node:|require\(/.test(text), f);
    assert.ok(!/window\.open|AppleID|appleid\.auth\.js/.test(text), f + ": no popup, no Apple script");
    assert.ok(!/from "\.\.\/server/.test(text), f);
  }
});

// ---- 0.30.1 hardening: the URL a device is given, and the origin it signs for

test("the keys URL must be https (http only for localhost, 127.0.0.1 and [::1]) and carry no credentials; header() signs only for the keys URL's origin", async () => {
  for (const bad of ["http://api.example.com/p/keys/", "ftp://api.example.com/", "/p/keys/", "https://user:pw@api.example.com/p/keys/", "not a url", ""]) {
    assert.throws(() => new BrowserDevice(APP, new MemoryKeyStore(), { keysUrl: bad }), refusedWith("url_invalid"), bad);
  }
  for (const ok of ["https://api.example.com/p/keys/", "http://localhost:8787/p/keys/", "http://127.0.0.1/p/keys/", "http://[::1]:3000/p/keys/"]) new BrowserDevice(APP, new MemoryKeyStore(), { keysUrl: ok });
  const { dev, k } = await keptDevice();
  assert.ok((await dev.header("POST", KEYS + "me", "{}")).includes("k=" + k));
  for (const other of ["https://evil.example.com/p/keys/me", "http://api.example.com/p/keys/me", "https://api.example.com:8443/p/keys/me", "/p/keys/me", "nope"]) {
    await assert.rejects(dev.header("POST", other, "{}"), refusedWith("origin_invalid"), other);
  }
});

test("r99: a browser key can never become a parent: no recover, no pasted-code answer", () => {
  for (const n of ["start", "startRecoverParent", "finishRecoverParent", "startAnswerCode", "finishAnswerCode"]) assert.equal(n in BrowserDevice.prototype, false, n);
});
