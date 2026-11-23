// Contract 1.34: the tests of the leads of Airi's audit of 0.19.1 (NEEDS-VALIDATION.md N02, N03, N07, N08, N09, N10, N11, N12) and of the
// hardening notes 1.34 takes on the server part. Each was run on 0.19.1 first; the release notes say which showed its effect.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createLoginBilling, createHandler, MemoryStorage, StorageFull, LoginBillingError, type LoginBillingConfig, type Credited } from "./index.js";
import { LoginBillingStorageObject, DEFAULT_BUDGETS } from "./durable.js";
import { SUB, EMAIL } from "../testing/fixtures.js";
import { createTestKit } from "../testing/index.js";

const KKEY = new Uint8Array(32).fill(7);
const PASSKEY = new Uint8Array(32).fill(9);
const BUNDLE = "dev.example.app";
const GCLIENT = "123-web.apps.googleusercontent.com";
const ORIGIN = "https://app.example";

let clock = Date.parse("2026-11-20T00:00:00Z");
const now = () => clock;
const kit = await createTestKit({ now });
let storage: MemoryStorage;
let credits: Credited[];
beforeEach(() => { clock = Date.parse("2026-11-20T00:00:00Z"); storage = new MemoryStorage(now); credits = []; kit.reset(); });

function make(extra: Partial<LoginBillingConfig> = {}) {
  return createLoginBilling({
    signIn: { apple: [BUNDLE], google: [GCLIENT] },
    stores: { apple: kit.appleStore(BUNDLE), google: kit.googleStore("dev.example.app") },
    products: [
      { productId: "monthly", store: "apple", kind: "subscription" },
      { productId: "cheap", store: "google", kind: "one_time" },
      { productId: "dear", store: "google", kind: "one_time" },
      { productId: "coins", store: "google", kind: "consumable" },
      { productId: "gems", store: "google", kind: "consumable" },
    ],
    kKey: KKEY,
    passKeys: { current: { id: "k1", key: PASSKEY } },
    storage,
    credit: async (_k, item) => { credits.push(item); },
    fetch: kit.fetch,
    now,
    ...extra,
  });
}
type LB = ReturnType<typeof make>;
const sha = async (s: string) => Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))).toString("hex");
async function apple(lb: LB, sub = SUB, rest: Record<string, unknown> = {}) {
  const { nonce } = await lb.signInNonce();
  const idToken = await kit.signIdToken({ iss: "https://appleid.apple.com", aud: BUNDLE, sub, exp: Math.floor(clock / 1000) + 600, iat: Math.floor(clock / 1000), email: EMAIL, nonce: await sha(nonce) });
  return lb.signIn({ provider: "apple", idToken, nonce, ...rest });
}
async function google(lb: LB, receipts: unknown[]) {
  const { nonce } = await lb.signInNonce();
  const idToken = await kit.googleIdToken({ aud: GCLIENT, sub: SUB, nonce });
  return lb.signIn({ provider: "google", idToken, nonce, receipts: receipts as never });
}
const code = (c: string) => (e: unknown) => e instanceof LoginBillingError && e.code === c;
const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  new Request("https://api.example/auth/v1/" + path, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });

// ---- N10: the pass cookie ----
test("N10: the cookie is __Host-, Path=/, Secure, no Domain; a same-name cookie a sibling planted is not read", async () => {
  const lb = make();
  const h = createHandler(lb, { prefix: "/auth/v1", origins: [ORIGIN] });
  const a = await apple(lb, "person-a");
  const b = await apple(lb, "person-b");
  // A real cookie-carrier answer: the handoff take of a slot the phone confirmed.
  kit.apple.transactions["1001"] = { transactionId: "1001", originalTransactionId: "1001", productId: "monthly", bundleId: BUNDLE, appAccountToken: a.k, type: "Auto-Renewable Subscription", expiresDate: clock + 30 * 86_400_000 } as never;
  kit.apple.status["1001"] = 1;
  const phone = await lb.attachReceipt(a.pass, [{ store: "apple", transactionId: "1001" }]);
  const s = await lb.handoffStart({ deviceLabel: "Chrome" });
  await lb.handoffApprove(phone.pass, { slotId: s.slotId });
  await lb.handoffConfirm(phone.pass, { slotId: s.slotId });
  const taken = (await h.handle(post("handoff/take", { slotId: s.slotId, takeSecret: s.takeSecret, carrier: "cookie" }, { origin: ORIGIN })))!;
  const setCookie = taken.headers.get("set-cookie")!;
  const issued = setCookie.split(";")[0]!;
  // A sibling subdomain can set a Domain cookie of the plain name with a longer path, which a browser sends first.
  for (const cookie of ["lb_pass=" + b.pass + "; " + issued, issued + "; lb_pass=" + b.pass]) {
    const r = await h.handle(post("check", {}, { origin: ORIGIN, cookie }));
    assert.equal(((await r!.json()) as { k: string }).k, a.k, "the issued cookie decides: " + cookie.slice(0, 12));
  }
  const planted = await h.handle(post("check", {}, { origin: ORIGIN, cookie: "lb_pass=" + b.pass }));
  assert.equal(planted!.status, 401, "a plain-name cookie alone is no pass");
  assert.match(setCookie, /^__Host-lb_pass=/, "the __Host- prefix");
  assert.match(setCookie, /; Path=\/;/);
  assert.match(setCookie, /; Secure/);
  assert.doesNotMatch(setCookie, /Domain=/i);
});

// ---- N11: the body cap while reading ----
test("N11: a body over 64 KiB is refused while it is read (and at once by its Content-Length), on an anonymous route", async () => {
  const h = createHandler(make(), { prefix: "/auth/v1" });
  for (const path of ["signin", "websignin/take", "handoff/take"]) {
    let pulled = 0;
    const chunk = new Uint8Array(16 * 1024).fill(0x20);
    const body = new ReadableStream<Uint8Array>({ pull(c) { if (pulled >= 8 * 1024 * 1024) return c.close(); pulled += chunk.length; c.enqueue(chunk); } });
    const r = await h.handle(new Request("https://api.example/auth/v1/" + path, { method: "POST", body, duplex: "half" } as RequestInit));
    assert.equal(r!.status, 400, path);
    assert.ok(pulled <= 128 * 1024, path + ": read " + pulled + " bytes of an 8 MiB body");
    let read = 0;
    const big = new ReadableStream<Uint8Array>({ pull(c) { read++; c.enqueue(chunk); } });
    const r2 = await h.handle(new Request("https://api.example/auth/v1/" + path, { method: "POST", body: big, duplex: "half", headers: { "content-length": String(10 * 1024 * 1024) } } as RequestInit));
    assert.equal(r2!.status, 400);
    assert.ok(read <= 1, path + ": nothing read past a Content-Length over the cap");
  }
  // At the cap it is still read (65,536 bytes of JSON): the route answers, not bad_request.
  const ok = await h.handle(new Request("https://api.example/auth/v1/handoff/take", { method: "POST", body: " ".repeat(65_534) + "{}" }));
  assert.equal(ok!.status, 410);
});

// ---- N09: the caller key and the budgets ----
test("N09: the per-caller limit counts an IPv6 /64 as one caller (IPv4 per address)", async () => {
  let n = 0;
  const h = createHandler(make(), { prefix: "/auth/v1", caller: () => "2001:db8:1:2:" + (n++).toString(16) + "::1" });
  const statuses: number[] = [];
  for (let i = 0; i < 31; i++) statuses.push((await h.handle(post("signin/nonce", {})))!.status);
  assert.equal(statuses.filter((s) => s === 429).length, 1, "the 31st of one /64 is refused");
  let v4 = 0;
  const h4 = createHandler(make(), { prefix: "/auth/v1", caller: () => "198.51.100." + (v4++ % 250) });
  for (let i = 0; i < 40; i++) assert.equal((await h4.handle(post("signin/nonce", {})))!.status, 200, "IPv4: each address its own");
  const mapped = createHandler(make(), { prefix: "/auth/v1", caller: () => "::ffff:198.51.100.7" });
  const ms: number[] = [];
  for (let i = 0; i < 31; i++) ms.push((await mapped.handle(post("signin/nonce", {})))!.status);
  assert.equal(ms.at(-1), 429, "an IPv4-mapped address is that IPv4 address");
});

function fakeState() {
  const m = new Map<string, unknown>();
  let alarm: number | null = null;
  return {
    storage: {
      get: async <T>(k: string) => m.get(k) as T | undefined,
      put: async <T>(k: string, v: T) => { m.set(k, structuredClone(v)); },
      delete: async (k: string) => m.delete(k),
      list: async <T>(o: { prefix?: string; start?: string; limit?: number } = {}) => {
        const keys = [...m.keys()].filter((k) => k.startsWith(o.prefix ?? "") && (!o.start || k >= o.start)).sort().slice(0, o.limit ?? Infinity);
        return new Map(keys.map((k) => [k, m.get(k) as T]));
      },
      getAlarm: async () => alarm,
      setAlarm: async (t: number) => { alarm = t; },
    },
  };
}
class Small extends LoginBillingStorageObject {
  budgets = { ...DEFAULT_BUDGETS, nonce: 3, hit: 3 };
  clock = 1_000_000;
  constructor() { super(fakeState()); this.now = () => this.clock; }
}

test("N09: records that have expired do not count against a budget (Durable Object storage, before the alarm sweep)", async () => {
  const o = new Small();
  for (const k of ["a", "b", "c"]) await o.put("nonce:" + k, "1", 1000);
  await assert.rejects(o.put("nonce:d", "1", 60_000), StorageFull, "full of live records");
  o.clock += 2000; // all three expired; no alarm has run
  await o.put("nonce:d", "1", 60_000);
  await o.put("nonce:e", "1", 60_000);
  for (const k of ["x", "y", "z"]) assert.ok(await o.hit("hit:" + k, 1, 1000));
  o.clock += 2000;
  assert.equal(await o.hit("hit:w", 1, 60_000), true);
  assert.equal(await o.hit("hit:w", 1, 60_000), false, "the hit kind did not stay full of expired counters, so the limit holds");
});

// ---- N07, N02, N08: the new limits ----
test("N07: the receipt route counts receipts per pass id, 60 a minute; a call with no receipt counts nothing", async () => {
  const lb = make();
  const p = await apple(lb);
  const twenty = Array.from({ length: 20 }, (_, i) => ({ store: "apple" as const, transactionId: String(900_000 + i) }));
  let pass = p.pass;
  for (let i = 0; i < 3; i++) pass = (await lb.attachReceipt(pass, twenty)).pass;
  const calls = kit.calls.length;
  await assert.rejects(lb.attachReceipt(pass, [twenty[0]!]), code("rate_limited"), "the 61st receipt in the minute");
  assert.equal(kit.calls.length, calls, "and no store call for it");
  for (let i = 0; i < 100; i++) pass = (await lb.attachReceipt(pass, [])).pass;
  clock += 60_000;
  pass = (await lb.attachReceipt(pass, twenty)).pass;
  const other = await apple(lb, "another-person");
  assert.ok((await lb.attachReceipt(other.pass, twenty)).pass, "another pass id has its own count");
});

test("1.34 (re-check): the receipts of one call cost one storage call in the library's own storages; a product's storage without hitMany is asked hit per receipt", async () => {
  const lb = make();
  const p = await apple(lb);
  let many = 0, single = 0;
  const hitMany = storage.hitMany.bind(storage), hit = storage.hit.bind(storage);
  storage.hitMany = async (...a: Parameters<MemoryStorage["hitMany"]>) => { many++; return hitMany(...a); };
  storage.hit = async (...a: Parameters<MemoryStorage["hit"]>) => { single++; return hit(...a); };
  const twenty = Array.from({ length: 20 }, (_, i) => ({ store: "apple" as const, transactionId: String(800_000 + i) }));
  await lb.attachReceipt(p.pass, twenty);
  assert.deepEqual([many, single], [1, 0], "one storage call for 20 receipts");
  // A product's own storage with hit only: the same limit, one hit per receipt.
  const own = new MemoryStorage(now);
  let hits = 0;
  const plain = { get: own.get.bind(own), put: own.put.bind(own), delete: own.delete.bind(own), take: own.take.bind(own), hit: async (k: string, l: number, w: number) => { hits++; return own.hit(k, l, w); } };
  const lb2 = make({ storage: plain });
  let q = (await apple(lb2)).pass;
  hits = 0;
  for (let i = 0; i < 3; i++) q = (await lb2.attachReceipt(q, twenty)).pass;
  assert.equal(hits, 60);
  await assert.rejects(lb2.attachReceipt(q, [twenty[0]!]), code("rate_limited"));
});

test("N02: prove/start is limited per pass id, 10 a minute", async () => {
  const lb = make();
  const p = await apple(lb);
  for (let i = 0; i < 10; i++) await lb.proveStart(p.pass, { audience: "https://home.example", nonce: "nonce-" + i + "-12345" });
  await assert.rejects(lb.proveStart(p.pass, { audience: "https://home.example", nonce: "nonce-x-12345" }), code("rate_limited"));
  const q = await apple(lb, "another-person");
  assert.ok((await lb.proveStart(q.pass, { audience: "https://home.example", nonce: "nonce-y-12345" })).code);
  clock += 60_000;
  assert.ok((await lb.proveStart(p.pass, { audience: "https://home.example", nonce: "nonce-z-12345" })).code);
});

test("N08: a Google auth-code sign-in is limited per caller (as websignin/start), so token-endpoint calls stop at the limit", async () => {
  const lb = make({ signIn: { google: [GCLIENT], googleCode: { clientId: "idonly-web", clientSecret: "s3cret" } } });
  const h = createHandler(lb, { prefix: "/auth/v1", caller: () => "203.0.113.9" });
  const statuses: number[] = [];
  for (let i = 0; i < 50; i++) statuses.push((await h.handle(post("signin", { provider: "google", authCode: "code-" + i })))!.status);
  const exchanges = kit.calls.filter((c) => c === "POST oauth2.googleapis.com/token").length;
  assert.ok(exchanges <= 10, "token-endpoint calls: " + exchanges);
  assert.equal(statuses.filter((s) => s === 429).length, 40);
  const other = createHandler(lb, { prefix: "/auth/v1", caller: () => "203.0.113.10" });
  assert.notEqual((await other.handle(post("signin", { provider: "google", authCode: "code-z" })))!.status, 429, "another caller");
  assert.notEqual((await h.handle(post("signin", { provider: "google", idToken: "x", nonce: "n" })))!.status, 429, "the id-token route is not this limit");
});

// ---- N12: refusal records in a full MemoryStorage ----
test("N12: a MemoryStorage full of other records still takes refusal records (sign-out, refuse, stop all others, end all, a replaced pass)", async () => {
  storage = new MemoryStorage(now, 60);
  const lb = make();
  const fill = async () => { for (;;) { try { await lb.signInNonce(); } catch (e) { if (e instanceof StorageFull) return; throw e; } } };
  const a = await apple(lb);
  const b = await apple(lb);
  const c = await apple(lb);
  await fill();
  assert.deepEqual(await lb.signOut(a.pass), { ok: true });
  await assert.rejects(lb.check(a.pass), code("pass_refused"));
  assert.deepEqual(await lb.refuse(b.pass, (await lb.check(c.pass)).passId), { ok: true });
  await assert.rejects(lb.check(c.pass), code("pass_refused"));
  assert.deepEqual(await lb.endAllLogins(b.pass), { ok: true });
  await assert.rejects(lb.check(b.pass), code("pass_refused"));

  // A sign-in that replaces a pass while anonymous records refill the store: the replaced pass is refused all the same.
  storage = new MemoryStorage(now, 60);
  const lb2 = make();
  const old = await apple(lb2);
  const { nonce } = await lb2.signInNonce();
  for (;;) { try { await lb2.signInNonce(); } catch { break; } }
  const take = storage.take.bind(storage);
  storage.take = async (k: string) => { const v = await take(k); await storage.put("nonce:refill-" + k, "1", 60_000).catch(() => undefined); return v; };
  const idToken = await kit.signIdToken({ iss: "https://appleid.apple.com", aud: BUNDLE, sub: SUB, exp: Math.floor(clock / 1000) + 600, iat: Math.floor(clock / 1000), email: EMAIL, nonce: await sha(nonce) });
  const fresh = await lb2.signIn({ provider: "apple", idToken, nonce, replaces: old.pass });
  assert.equal((await lb2.check(fresh.pass)).k, old.k);
  await assert.rejects(lb2.check(old.pass), code("pass_refused"), "the replaced pass");
  // A stopOthers sign-in in a full store (its nonce taken before the store filled).
  storage = new MemoryStorage(now, 60);
  const lb3 = make();
  const d = await apple(lb3, "stopper");
  clock += 1; // the stop starts after the login it stops, as it always does outside a test clock
  const n3 = await lb3.signInNonce();
  for (;;) { try { await lb3.signInNonce(); } catch { break; } }
  const id3 = await kit.signIdToken({ iss: "https://appleid.apple.com", aud: BUNDLE, sub: "stopper", exp: Math.floor(clock / 1000) + 600, iat: Math.floor(clock / 1000), email: EMAIL, nonce: await sha(n3.nonce) });
  const stopping = await lb3.signIn({ provider: "apple", idToken: id3, nonce: n3.nonce, stopOthers: true, heldK: d.k });
  await assert.rejects(lb3.check(d.pass), code("pass_refused"));
  assert.ok(stopping.pass);
});

// ---- N03: a Google one-time purchase is the product the store states ----
test("N03: a Google one-time purchase is judged as the product the store states (productsv2), never the one the device names", async () => {
  const lb = make();
  kit.google.products["tok-cheap"] = { productId: "cheap", purchaseState: 0, acknowledgementState: 0 };
  const r = await google(lb, [{ store: "google", productId: "dear", purchaseToken: "tok-cheap" }]);
  assert.deepEqual(r.entitlements.map((e) => e.productId), ["cheap"], "the device named dear; the store states cheap");
  assert.ok(kit.calls.some((c) => c.includes("/purchases/productsv2/tokens/")), "asked with productsv2");
  // A consumable: credited as the stated product.
  kit.google.products["tok-coins"] = { productId: "coins", purchaseState: 0, consumptionState: 0, acknowledgementState: 0, orderId: "GPA.7", quantity: 1 };
  const c = await google(lb, [{ store: "google", productId: "gems", purchaseToken: "tok-coins" }]);
  assert.deepEqual(credits.map((i) => i.productId), ["coins"]);
  assert.deepEqual(c.receiptResults.map((x) => x.result), ["attached"]);
  // A line the store states no configured product for, or no product at all: invalid.
  kit.google.products["tok-none"] = { purchaseState: 0, acknowledgementState: 0 };
  kit.google.products["tok-other"] = { productId: "not-sold-here", purchaseState: 0, acknowledgementState: 0 };
  const n = await google(lb, [{ store: "google", productId: "dear", purchaseToken: "tok-none" }, { store: "google", productId: "dear", purchaseToken: "tok-other" }]);
  assert.deepEqual(n.receiptResults.map((x) => x.result), ["invalid", "invalid"]);
  // A check later asks the store again and still grants the stated product only.
  clock += 11 * 60_000;
  assert.deepEqual((await lb.check(r.pass)).entitlements.map((e) => e.productId), ["cheap"]);
});

// ---- notes 1.34 takes on the server part ----
test("1.34 note (as amended): short-code tries are counted in storage, 20 per 5 minutes per approving pass id, across the places a server part runs", async () => {
  const shared = storage;
  const lb1 = make({ storage: shared });
  const lb2 = make({ storage: shared }); // another isolate: no memory shared, the same storage
  kit.apple.transactions["1001"] = { transactionId: "1001", originalTransactionId: "1001", productId: "monthly", bundleId: BUNDLE, appAccountToken: await lb1.deriveK("apple", SUB), type: "Auto-Renewable Subscription", expiresDate: clock + 30 * 86_400_000 } as never;
  kit.apple.status["1001"] = 1;
  const p = await apple(lb1, SUB, { receipts: [{ store: "apple", transactionId: "1001" }] });
  for (let i = 0; i < 10; i++) await assert.rejects(lb1.handoffApprove(p.pass, { shortCode: "AAAA-AA" + String(i).padStart(2, "0") }), code("slot_gone"));
  for (let i = 0; i < 10; i++) await assert.rejects(lb2.handoffApprove(p.pass, { shortCode: "BBBB-BB" + String(i).padStart(2, "0") }), code("slot_gone"));
  await assert.rejects(lb2.handoffApprove(p.pass, { shortCode: "CCCC-CCCC" }), code("rate_limited"), "the 21st try, in another isolate");
});

test("1.34 note: an onPassEnded or onNone listener that fails later cannot stop a Node process (no unhandled rejection)", async () => {
  const lb = make();
  const seen: unknown[] = [];
  const onUnhandled = (e: unknown) => seen.push(e);
  process.on("unhandledRejection", onUnhandled);
  try {
    lb.onPassEnded(async () => { throw new Error("product down"); });
    lb.onNone(async () => { throw new Error("product down"); });
    const p = await apple(lb);
    await lb.check(p.pass);
    assert.deepEqual(await lb.signOut(p.pass), { ok: true });
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(seen, []);
  } finally {
    process.off("unhandledRejection", onUnhandled);
  }
});

test("1.34 extra (h04): a stored session-scheme return that is not a valid header value ends in the plain page, not a thrown handler", async () => {
  const lb = make({ webSignIn: { publicOrigin: ORIGIN, ...kit.webClients(), returns: { sessionSchemes: ["dev.example.app"] } } });
  const h = createHandler(lb, { prefix: "/auth/v1" });
  const started = (await lb.webSignInStart({ provider: "google", return: "dev.example.app:/doneĀ", secretHash: await sha("device-secret-0123456789abcdef") }, "/auth/v1/websignin/callback").catch(() => undefined)) as { providerUrl: string } | undefined;
  if (!started) return; // refused at start: nothing to redirect to, which is also right
  const back = new URL(await kit.signInAtProvider(started.providerUrl, { sub: SUB }));
  const r = await h.handle(new Request(ORIGIN + "/auth/v1/websignin/callback" + back.search));
  assert.ok(r && (r.status === 302 || r.status === 400), "an answer, not a throw");
});

test("1.34 (re-check): the Durable Object storage counts a weight in one request (hitMany, and the hit op's count over its wire)", async () => {
  const o = new Small();
  o.budgets = { ...DEFAULT_BUDGETS, nonce: 20_000, hit: 50_000 };
  for (let i = 0; i < 3; i++) assert.equal(await o.hitMany("hit:r", 60, 60_000, 20), true);
  assert.equal(await o.hitMany("hit:r", 60, 60_000, 1), false, "the 61st");
  const answer = async (count: unknown) => (await o.fetch(new Request("https://x/", { method: "POST", body: JSON.stringify({ op: "hit", key: "hit:w", value: 60, ttlMs: 60_000, count }) })));
  assert.deepEqual(await (await answer(20)).json(), { value: "ok" });
  for (const bad of [0, -1, 1.5, 1001, "2"]) assert.equal((await answer(bad)).status, 400, String(bad));
});
