import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createLoginBilling, createHandler, MemoryStorage, LoginBillingError, deriveKWith, type LoginBillingConfig, type Credited } from "./index.js";
import { fakeFetch, json, SUB, EMAIL, NAME, type Route } from "../testing/fixtures.js";
import { createTestKit } from "../testing/index.js";

const KKEY = new Uint8Array(32).fill(7);
const PASSKEY = new Uint8Array(32).fill(9);
const BUNDLE = "dev.example.app";
const GCLIENT = "123-web.apps.googleusercontent.com";
const K = await deriveKWith(KKEY, "apple", SUB);
const GK = await deriveKWith(KKEY, "google", SUB);

let clock = Date.parse("2026-11-20T00:00:00Z");
const now = () => clock;
const nowS = () => Math.floor(clock / 1000);

const kit = await createTestKit({ now });
const jwks: Route = (u, init) => (u.host === "appleid.apple.com" || u.host === "www.googleapis.com") ? kit.fetch(u.href, init) : undefined;

let storage: MemoryStorage;
let calls: string[];
let credits: [string, Credited][];

function make(extra: Partial<LoginBillingConfig> = {}) {
  calls = kit.calls;
  const f = { fetch: kit.fetch };
  return createLoginBilling({
    signIn: { apple: [BUNDLE], google: [GCLIENT] },
    stores: { apple: kit.appleStore(BUNDLE), google: kit.googleStore("dev.example.app") },
    products: [
      { productId: "monthly", store: "apple", kind: "subscription" },
      { productId: "yearly", store: "apple", kind: "subscription" },
      { productId: "unlock", store: "apple", kind: "one_time" },
      { productId: "coins", store: "apple", kind: "consumable" },
      { productId: "monthly", store: "google", kind: "subscription" },
      { productId: "unlock", store: "google", kind: "one_time" },
      { productId: "coins", store: "google", kind: "consumable" },
    ],
    kKey: KKEY,
    passKeys: { current: { id: "k1", key: PASSKEY } },
    storage,
    credit: async (k, item) => { credits.push([k, item]); },
    fetch: f.fetch,
    now,
    ...extra,
  });
}

const sha = async (s: string) => Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))).toString("hex");
const appleToken = (claims: Record<string, unknown> = {}) => kit.signIdToken({ iss: "https://appleid.apple.com", aud: BUNDLE, sub: SUB, exp: nowS() + 600, iat: nowS(), email: EMAIL, ...claims });
const googleToken = (claims: Record<string, unknown> = {}) => kit.signIdToken({ iss: "https://accounts.google.com", aud: GCLIENT, sub: SUB, exp: nowS() + 600, email: EMAIL, name: NAME, picture: "https://example.com/p.png", ...claims });
type LB = ReturnType<typeof make>;
/** An approval of an old slot is never the 1.20 not_needed outcome. */
type Approved = { slotId: string; deviceLabel: string; checkNumber: string };
/** Sign in as the phone would: server nonce, Apple gets its SHA-256, Google the value. */
async function signApple(lb: LB, rest: Record<string, unknown> = {}, claims: Record<string, unknown> = {}) {
  const { nonce } = await lb.signInNonce();
  return lb.signIn({ provider: "apple", idToken: await appleToken({ nonce: await sha(nonce), ...claims }), nonce, ...rest });
}
async function signGoogle(lb: LB, rest: Record<string, unknown> = {}, claims: Record<string, unknown> = {}) {
  const { nonce } = await lb.signInNonce();
  return lb.signIn({ provider: "google", idToken: await googleToken({ nonce, ...claims }), nonce, ...rest });
}
const results = (r: { receiptResults: { result: string }[] }) => r.receiptResults.map((x) => x.result);
const code = (c: string) => (e: unknown) => e instanceof LoginBillingError && e.code === c;

beforeEach(() => {
  clock = Date.parse("2026-11-20T00:00:00Z");
  storage = new MemoryStorage(now);
  credits = [];
  kit.reset();
  kit.apple.transactions = {
      "1001": { transactionId: "1001", originalTransactionId: "1001", productId: "monthly", bundleId: BUNDLE, type: "Auto-Renewable Subscription", expiresDate: clock + 20 * 86400_000, appAccountToken: K.toUpperCase() },
      "1002": { transactionId: "1002", originalTransactionId: "1002", productId: "unlock", bundleId: BUNDLE, type: "Non-Consumable" },
      "1003": { transactionId: "1003", originalTransactionId: "1003", productId: "coins", bundleId: BUNDLE, type: "Consumable", quantity: 3, appAccountToken: K },
      "1004": { transactionId: "1004", originalTransactionId: "1004", productId: "monthly", bundleId: BUNDLE, appAccountToken: "11111111-1111-4111-8111-111111111111" },
      "2001": { transactionId: "2001", originalTransactionId: "2001", productId: "monthly", bundleId: BUNDLE, expiresDate: clock + 86400_000, sandbox: true, appAccountToken: K },
    } as never;
  kit.google.subscriptions = { "gtok-sub": { subscriptionState: "SUBSCRIPTION_STATE_ACTIVE", acknowledgementState: "ACKNOWLEDGEMENT_STATE_PENDING", lineItems: [{ productId: "monthly", expiryTime: new Date(clock + 30 * 86400_000).toISOString() }], externalAccountIdentifiers: { obfuscatedExternalAccountId: GK } } };
  kit.google.products = {
      "gtok-unlock": { productId: "unlock", purchaseState: 0, acknowledgementState: 0, obfuscatedExternalAccountId: GK },
      "gtok-coins": { productId: "coins", purchaseState: 0, consumptionState: 0, acknowledgementState: 0, orderId: "GPA.1", quantity: 2, obfuscatedExternalAccountId: GK },
    };
});

test("sign-in reads the subject only and derives K; no receipt = no entitlement", async () => {
  const lb = make();
  const r = await signApple(lb, {deviceLabel: "iPhone" });
  assert.equal(r.k, K);
  assert.equal(r.purchaseMark, K);
  assert.deepEqual(r.entitlements, []);
  assert.equal(await lb.deriveK("apple", SUB), K);
  assert.equal(lb.known(K), "none");
});

test("id token checks: audience, issuer, expiry, signature; nonce issued by the server, single use, hashed for Apple only", async () => {
  const lb = make();
  const n = async () => (await lb.signInNonce()).nonce;
  const nonce1 = await n();
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken({ aud: "other", nonce: await sha(nonce1) }), nonce: nonce1 }), code("signin_invalid"));
  const nonce2 = await n();
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken({ iss: "https://evil", nonce: await sha(nonce2) }), nonce: nonce2 }), code("signin_invalid"));
  const nonce3 = await n();
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken({ exp: nowS() - 120, nonce: await sha(nonce3) }), nonce: nonce3 }), code("signin_invalid"));
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken() }), code("signin_invalid"), "nonce required");
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken({ nonce: await sha("AAAAAAAAAAAAAAAAAAAAAA") }), nonce: "AAAAAAAAAAAAAAAAAAAAAA" }), code("signin_invalid"), "a nonce this server never issued");
  const raw = await n();
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken({ nonce: raw }), nonce: raw }), code("signin_invalid"), "Apple must carry the hash");
  const hashedForGoogle = await n();
  await assert.rejects(lb.signIn({ provider: "google", idToken: await googleToken({ nonce: await sha(hashedForGoogle) }), nonce: hashedForGoogle }), code("signin_invalid"), "Google must carry the value");
  const once = await n();
  const token = await appleToken({ nonce: await sha(once) });
  assert.equal((await lb.signIn({ provider: "apple", idToken: token, nonce: once })).k, K);
  await assert.rejects(lb.signIn({ provider: "apple", idToken: token, nonce: once }), code("signin_invalid"), "replay of the same token and nonce");
  const old = await n();
  clock += 6 * 60_000;
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken({ nonce: await sha(old) }), nonce: old }), code("signin_invalid"), "expired nonce");
  assert.equal((await signGoogle(lb)).k, GK);
  const good = await appleToken();
  await assert.rejects(lb.signIn({ provider: "apple", idToken: good.slice(0, -4) + "AAAA", nonce: await n() }), code("signin_invalid"));
  await assert.rejects(lb.signIn({ provider: "facebook" as never, idToken: good, nonce: await n() }), code("signin_invalid"));
  await assert.rejects(lb.signIn({ provider: "constructor" as never, idToken: good, nonce: await n() }), code("signin_invalid"));
});

test("Apple subscription receipt: mark matches (case-insensitive), entitlement listed, status 4 = grace", async () => {
  const lb = make();
  const r = await signApple(lb, {receipts: [{ store: "apple", transactionId: "1001" }] });
  assert.deepEqual(r.entitlements.map((e) => [e.productId, e.kind, e.store]), [["monthly", "subscription", "apple"]]);
  assert.equal(lb.known(K), "active");
  kit.apple.status["1001"] = 4;
  clock += 11 * 60_000;
  kit.apple.renewal["1001"] = { gracePeriodExpiresDate: clock + 3 * 86400_000 };
  const c = await lb.check(r.pass);
  assert.equal(c.entitlements[0]!.expiresAt, new Date(clock + 3 * 86400_000).toISOString());
  kit.apple.status["1001"] = 2;
  clock += 11 * 60_000;
  assert.deepEqual((await lb.check(r.pass)).entitlements, []);
});

test("receipts are judged one by one and never fail the call", async () => {
  const lb = make();
  const r = await signApple(lb, { receipts: [{ store: "apple", transactionId: "1004" }, { store: "apple", transactionId: "1001" }, { store: "apple", transactionId: "9999" }, { store: "google", productId: "nope", purchaseToken: "x" }] });
  assert.deepEqual(results(r), ["other_account", "attached", "invalid", "invalid"]);
  assert.equal(r.entitlements.length, 1, "the foreign receipt does not block the own one");
  const sb = await signApple(lb, { receipts: [{ store: "apple", transactionId: "2001" }] });
  assert.deepEqual(results(sb), ["attached"], "sandbox found after production");
  kit.down = true;
  const down = await signApple(make(), { receipts: [{ store: "apple", transactionId: "1001" }] });
  assert.deepEqual(results(down), ["store_unreachable"], "a store outage does not block sign-in");
  await assert.rejects(signApple(lb, { receipts: Array.from({ length: 21 }, () => ({ store: "apple", transactionId: "1001" })) }), code("bad_request"));
});

test("Apple one-time: alive until revoked; unmarked purchase accepted", async () => {
  const lb = make();
  const r = await signApple(lb, {receipts: [{ store: "apple", transactionId: "1002" }] });
  assert.deepEqual(r.entitlements.map((e) => e.kind), ["one_time"]);
  kit.apple.transactions["1002"]!.revocationDate = clock;
  clock += 11 * 60_000;
  assert.deepEqual((await lb.check(r.pass)).entitlements, []);
});

test("consumables: credit is awaited and idempotent by purchaseId; invalid without the callback; a failing credit is store_unreachable and not consumed", async () => {
  const lb = make();
  const r = await signApple(lb, { receipts: [{ store: "apple", transactionId: "1003" }] });
  assert.deepEqual(r.credited, [{ purchaseId: "apple:1003", productId: "coins", quantity: 3 }]);
  const g = await signGoogle(lb, { receipts: [{ store: "google", productId: "coins", purchaseToken: "gtok-coins" }] });
  assert.deepEqual(g.credited, [{ purchaseId: "google:GPA.1", productId: "coins", quantity: 2 }]);
  assert.equal(kit.google.products["gtok-coins"]!.consumptionState, 1);
  assert.deepEqual(credits.map(([k, i]) => [k, i.purchaseId]), [[K, "apple:1003"], [GK, "google:GPA.1"]]);
  const lb3 = make({ credit: undefined });
  assert.deepEqual(results(await signApple(lb3, { receipts: [{ store: "apple", transactionId: "1003" }] })), ["invalid"]);
  const lb4 = make({ credit: async () => { throw new Error("db down"); } });
  kit.google.products["gtok-coins"]!.consumptionState = 0;
  assert.deepEqual(results(await signGoogle(lb4, { receipts: [{ store: "google", productId: "coins", purchaseToken: "gtok-coins" }] })), ["store_unreachable"]);
  assert.equal(kit.google.products["gtok-coins"]!.consumptionState, 0, "not consumed when crediting failed");
});

test("Google subscription and one-time: acknowledged after the mark check; another account's purchase is other_account and not acknowledged", async () => {
  const lb = make();
  const r = await signGoogle(lb, { receipts: [{ store: "google", productId: "monthly", purchaseToken: "gtok-sub" }, { store: "google", productId: "unlock", purchaseToken: "gtok-unlock" }] });
  assert.deepEqual(r.entitlements.map((e) => e.productId).sort(), ["monthly", "unlock"]);
  assert.equal(kit.google.subscriptions["gtok-sub"]!.acknowledgementState, "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED");
  assert.equal(kit.google.products["gtok-unlock"]!.acknowledgementState, 1);
  kit.google.subscriptions["gtok-sub"]!.externalAccountIdentifiers = { obfuscatedExternalAccountId: K };
  kit.google.subscriptions["gtok-sub"]!.acknowledgementState = "ACKNOWLEDGEMENT_STATE_PENDING";
  assert.deepEqual(results(await signGoogle(lb, { receipts: [{ store: "google", productId: "monthly", purchaseToken: "gtok-sub" }] })), ["other_account"]);
  assert.equal(kit.google.subscriptions["gtok-sub"]!.acknowledgementState, "ACKNOWLEDGEMENT_STATE_PENDING", "not acknowledged for another account");
  kit.google.subscriptions["gtok-sub"]!.externalAccountIdentifiers = { obfuscatedExternalAccountId: GK };
  kit.google.subscriptions["gtok-sub"]!.subscriptionState = "SUBSCRIPTION_STATE_CANCELED";
  clock += 11 * 60_000;
  assert.equal((await lb.check(r.pass)).entitlements.length, 2, "canceled keeps access until expiry");
  clock += 31 * 86400_000;
  await assert.rejects(lb.check(r.pass), code("pass_expired"));
});

const OTHER = "11111111-1111-4111-8111-111111111111";

test("ended (contract 1.13): Apple expired or revoked is ended before the mark; billing retry and grace are not; a live foreign purchase stays other_account", async () => {
  const lb = make();
  const one = async (id: string) => results(await signApple(lb, { receipts: [{ store: "apple", transactionId: id }] }))[0];
  assert.equal(await one("1004"), "other_account", "alive, another K");
  for (const [status, want] of [[3, "other_account"], [4, "other_account"], [2, "ended"], [5, "ended"]] as const) {
    kit.apple.status["1004"] = status;
    assert.equal(await one("1004"), want, "foreign subscription, status " + status);
  }
  kit.apple.status["1001"] = 2;
  assert.equal(await one("1001"), "ended", "own K, expired");
  kit.apple.status["1001"] = 3;
  assert.equal(await one("1001"), "invalid", "own K, billing retry: not alive, not over");
  kit.apple.status["1001"] = 1;
  kit.apple.transactions["1001"]!.revocationDate = clock;
  assert.equal(await one("1001"), "ended", "a revocation date on an active status");
  kit.apple.transactions["1002"]!.revocationDate = clock;
  kit.apple.transactions["1002"]!.appAccountToken = OTHER;
  assert.equal(await one("1002"), "ended", "one-time refunded, another K");
  kit.apple.transactions["1003"]!.appAccountToken = OTHER;
  assert.equal(await one("1003"), "other_account", "a consumable not refunded waits for its account");
  kit.apple.transactions["1003"]!.revocationDate = clock;
  assert.equal(await one("1003"), "ended", "a refunded consumable is over");
  assert.deepEqual(credits, [], "nothing credited for another account or an ended purchase");
});

test("ended (contract 1.13): Google EXPIRED, CANCELED past expiry and a refunded product are ended before the mark; ON_HOLD, PAUSED, PENDING are not; nothing acknowledged", async () => {
  const lb = make();
  const sub = kit.google.subscriptions["gtok-sub"]!;
  sub.externalAccountIdentifiers = { obfuscatedExternalAccountId: OTHER };
  const one = async (productId: string, purchaseToken: string) => results(await signGoogle(lb, { receipts: [{ store: "google", productId, purchaseToken }] }))[0];
  assert.equal(await one("monthly", "gtok-sub"), "other_account");
  for (const [state, want] of [["SUBSCRIPTION_STATE_ON_HOLD", "other_account"], ["SUBSCRIPTION_STATE_PAUSED", "other_account"], ["SUBSCRIPTION_STATE_PENDING", "other_account"], ["SUBSCRIPTION_STATE_CANCELED", "other_account"], ["SUBSCRIPTION_STATE_EXPIRED", "ended"]] as const) {
    sub.subscriptionState = state;
    assert.equal(await one("monthly", "gtok-sub"), want, state);
  }
  sub.subscriptionState = "SUBSCRIPTION_STATE_CANCELED";
  sub.lineItems = [{ productId: "monthly", expiryTime: new Date(clock - 1000).toISOString() }];
  assert.equal(await one("monthly", "gtok-sub"), "ended", "canceled, expiry past");
  sub.lineItems = [{ productId: "monthly" }];
  assert.equal(await one("monthly", "gtok-sub"), "other_account", "canceled with no stated expiry is not ended");
  assert.equal(sub.acknowledgementState, "ACKNOWLEDGEMENT_STATE_PENDING");
  const unlock = kit.google.products["gtok-unlock"]!;
  unlock.obfuscatedExternalAccountId = OTHER;
  unlock.purchaseState = 2;
  assert.equal(await one("unlock", "gtok-unlock"), "other_account", "pending is not over");
  unlock.purchaseState = 1;
  assert.equal(await one("unlock", "gtok-unlock"), "ended", "refunded or voided");
  unlock.obfuscatedExternalAccountId = GK;
  assert.equal(await one("unlock", "gtok-unlock"), "ended", "own K, refunded");
  assert.equal(unlock.acknowledgementState, 0, "an ended purchase is never acknowledged");
  kit.google.products["gtok-coins"]!.purchaseState = 1;
  assert.equal(await one("coins", "gtok-coins"), "ended");
  assert.deepEqual(credits, []);
});

test("ended (contract 1.13) only from a state the store stated: a subscription missing from the status list, a 404, a partial body or an outage is never ended", async () => {
  kit.apple.status["1004"] = 2; // would be ended if Apple listed it
  const missing = make({ fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
    const u = new URL(String(input));
    return u.pathname.startsWith("/inApps/v1/subscriptions/") ? json({ data: [{ subscriptionGroupIdentifier: "lb-test", lastTransactions: [] }] }) : kit.fetch(input, init);
  }) as typeof fetch });
  assert.deepEqual(results(await signApple(missing, { receipts: [{ store: "apple", transactionId: "1004" }, { store: "apple", transactionId: "1001" }] })), ["other_account", "invalid"]);
  const partial = make({ fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
    const u = new URL(String(input));
    return u.pathname.includes("subscriptionsv2") ? json({ lineItems: [{ productId: "monthly" }] }) : kit.fetch(input, init);
  }) as typeof fetch });
  assert.deepEqual(results(await signGoogle(partial, { receipts: [{ store: "google", productId: "monthly", purchaseToken: "gtok-sub" }] })), ["invalid"], "no state in the body");
  const lb = make();
  assert.deepEqual(results(await signGoogle(lb, { receipts: [{ store: "google", productId: "monthly", purchaseToken: "unknown-token" }, { store: "google", productId: "unlock", purchaseToken: "unknown-token" }] })), ["invalid", "invalid"], "404");
  kit.down = true;
  assert.deepEqual(results(await signApple(make(), { receipts: [{ store: "apple", transactionId: "1004" }] })), ["store_unreachable"]);
});

test("dead refs are dropped from the pass; at most 10 refs; the sealed pass stays under 3500 bytes", async () => {
  const lb = make();
  const r = await signApple(lb, { receipts: [{ store: "apple", transactionId: "1001" }, { store: "apple", transactionId: "1002" }] });
  assert.equal((await lb.check(r.pass)).refs.length, 2);
  kit.apple.transactions["1002"]!.revocationDate = clock;
  clock += 11 * 60_000;
  const c = await lb.check(r.pass);
  assert.equal(c.refs.length, 1);
  assert.ok(c.renewedPass, "a changed ref list re-issues the pass");
  assert.equal((await lb.check(c.renewedPass!)).refs.length, 1);
  for (let i = 0; i < 15; i++) {
    const t = "gtok-" + "x".repeat(180) + i;
    kit.google.subscriptions[t] = { subscriptionState: "SUBSCRIPTION_STATE_ACTIVE", acknowledgementState: "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED", lineItems: [{ productId: "monthly", expiryTime: new Date(clock + 86400_000).toISOString() }] };
  }
  const many = Array.from({ length: 15 }, (_, i) => ({ store: "google" as const, productId: "monthly", purchaseToken: "gtok-" + "x".repeat(180) + i }));
  const g = await signGoogle(lb, { receipts: many });
  assert.ok(g.pass.length < 3500, "sealed size " + g.pass.length);
  const refs = (await lb.check(g.pass)).refs;
  assert.ok(refs.length <= 10);
  assert.equal(refs[refs.length - 1]!.id, many[14]!.purchaseToken, "the newest are kept");
});

test("pass lifetime: renewed after 24 h, expires 14 days after the last renewal, refused ids", async () => {
  const lb = make();
  const r = await signApple(lb);
  assert.equal((await lb.check(r.pass)).renewedPass, undefined);
  clock += 25 * 3600_000;
  const c = await lb.check(r.pass);
  assert.ok(c.renewedPass);
  clock += 13 * 86400_000;
  await assert.rejects(lb.check(r.pass), code("pass_expired"));
  assert.equal((await lb.check(c.renewedPass!)).k, K);
  await lb.signOut(c.renewedPass!);
  await assert.rejects(lb.check(c.renewedPass!), code("pass_refused"));
});

test("store unreachable: last answer used, none = unknown (served)", async () => {
  const lb = make();
  const r = await signApple(lb, { receipts: [{ store: "apple", transactionId: "1001" }] });
  kit.down = true;
  clock += 11 * 60_000;
  assert.equal((await lb.check(r.pass)).entitlements.length, 1, "last answer");
  const fresh = make();
  assert.equal((await fresh.check(r.pass)).entitlements.length, 1, "unknown is served");
});

test("only a store pass may approve, confirm, refuse, stop all others or attach receipts", async () => {
  const lb = make();
  const phone = await signApple(lb, { receipts: [{ store: "apple", transactionId: "1001" }] });
  const s = await lb.handoffStart({ deviceLabel: "PC" });
  await lb.handoffApprove(phone.pass, { slotId: s.slotId });
  const issued = await lb.handoffConfirm(phone.pass, { slotId: s.slotId });
  const web = ((await lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret })) as { pass: string }).pass;
  assert.equal((await lb.check(web)).kind, "handoff");
  assert.equal((await lb.check(phone.pass)).kind, "store");
  const s2 = await lb.handoffStart({ deviceLabel: "attacker" });
  await assert.rejects(lb.handoffApprove(web, { slotId: s2.slotId }), code("not_store_device"));
  await assert.rejects(lb.handoffConfirm(web, { slotId: s2.slotId }), code("not_store_device"));
  assert.equal((lb as Record<string, unknown>).stopAllOthers, undefined, "no pass-authenticated stop (SEC-058)");
  await assert.rejects(lb.refuse(web, (await lb.check(phone.pass)).pid), code("not_store_device"));
  await assert.rejects(lb.attachReceipt(web, [{ store: "apple", transactionId: "1001" }]), code("not_store_device"));
  assert.equal((await lb.check(phone.pass)).k, K, "the owner is not locked out");
  assert.deepEqual(await lb.signOut(web), { ok: true }, "any pass may sign itself out");
  assert.ok(issued.issuedPassId);
});

test("billing off and exempt K: entitlements without any store call", async () => {
  const off = make({ billing: "off", stores: {} });
  const r = await signApple(off, {receipts: [{ store: "apple", transactionId: "1001" }] });
  assert.deepEqual(r.entitlements.map((e) => [e.productId, e.store]).sort(), [["monthly", "exempt"], ["unlock", "exempt"], ["yearly", "exempt"]]);
  const ex = make({ exemptK: [K], exemptProducts: ["monthly"] });
  const before = calls.length;
  const e = await signApple(ex);
  assert.deepEqual(e.entitlements, [{ productId: "monthly", kind: "subscription", store: "exempt" }]);
  assert.equal(calls.filter((c, i) => i >= before && c.includes("storekit")).length, 0);
});

test("QR handoff: start, approve, confirm, take; the new pass has the same K and refs", async () => {
  const lb = make();
  const phone = await signApple(lb, {receipts: [{ store: "apple", transactionId: "1001" }] });
  const s = await lb.handoffStart({ deviceLabel: "Windows PC\u0007" });
  assert.match(s.shortCode, /^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
  assert.match(s.checkNumber, /^\d{2}$/);
  assert.equal(s.qrPayload, "lbq1:" + s.slotId);
  assert.deepEqual(await lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }), { status: "pending" });
  const a = (await lb.handoffApprove(phone.pass, { shortCode: s.shortCode.toLowerCase().replace("-", " ") })) as Approved;
  assert.deepEqual([a.slotId, a.deviceLabel, a.checkNumber], [s.slotId, "Windows PC", s.checkNumber]);
  const c = await lb.handoffConfirm(phone.pass, { slotId: s.slotId });
  const t = await lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret });
  assert.equal(t.status, "ready");
  const other = await lb.check((t as { pass: string }).pass);
  assert.equal(other.k, K);
  assert.equal(other.pid, c.issuedPassId);
  assert.equal(other.label, "Windows PC");
  assert.equal(other.entitlements.length, 1);
  await assert.rejects(lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }), code("slot_gone"));
  await lb.refuse(phone.pass, c.issuedPassId);
  await assert.rejects(lb.check((t as { pass: string }).pass), code("pass_refused"));
  assert.equal((await lb.check(phone.pass)).k, K, "the phone keeps working");
});

test("handoff guards: no entitlement, confirm by another pass, wrong takeSecret 5x, shortCode misses, expiry, foreign refuse", async () => {
  const lb = make();
  const free = await signApple(lb);
  const paid = await signApple(lb, {receipts: [{ store: "apple", transactionId: "1001" }] });
  const paid2 = await signApple(lb, {receipts: [{ store: "apple", transactionId: "1001" }] });
  const s = await lb.handoffStart({ deviceLabel: "Web" });
  await assert.rejects(lb.handoffApprove(free.pass, { slotId: s.slotId }), code("no_entitlement"));
  await assert.rejects(lb.handoffConfirm(paid.pass, { slotId: s.slotId }), code("slot_gone"), "confirm before approve");
  await lb.handoffApprove(paid.pass, { slotId: s.slotId });
  await assert.rejects(lb.handoffConfirm(paid2.pass, { slotId: s.slotId }), code("slot_gone"), "confirm by another pass");
  for (let i = 0; i < 4; i++) await assert.rejects(lb.handoffTake({ slotId: s.slotId, takeSecret: "AAAAAAAAAAAAAAAAAAAAAA" }), code("slot_gone"));
  assert.deepEqual(await lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }), { status: "pending" });
  await assert.rejects(lb.handoffTake({ slotId: s.slotId, takeSecret: "AAAAAAAAAAAAAAAAAAAAAA" }), code("slot_gone"));
  await assert.rejects(lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }), code("slot_gone"), "slot died after 5 wrong tries");
  for (let i = 0; i < 20; i++) await assert.rejects(lb.handoffApprove(paid.pass, { shortCode: "ZZZZ-ZZ" + String(i).padStart(2, "0") }), code("slot_gone")); // 1.34 as amended: 20 tries per 5 minutes
  const s2 = await lb.handoffStart({});
  await assert.rejects(lb.handoffApprove(paid.pass, { shortCode: s2.shortCode }), code("rate_limited"));
  assert.equal(((await lb.handoffApprove(paid2.pass, { shortCode: s2.shortCode })) as Approved).slotId, s2.slotId, "other callers are not limited");
  clock += 6 * 60_000;
  await assert.rejects(lb.handoffConfirm(paid2.pass, { slotId: s2.slotId }), code("slot_gone"), "expired");
  const stranger = await signGoogle(lb);
  await assert.rejects(lb.refuse(stranger.pass, paid.pass.length ? (await lb.check(paid.pass)).pid : ""), code("bad_request"));
});

// 1.27: the client id is configured in the short form; the exchange carries the full form and Google's id token has the full-form aud.
test("Google id-only route: code exchange, refusal on e-mail scope or claim, tokens revoked; off unless configured", async () => {
  const off = make();
  await assert.rejects(off.signIn({ provider: "google", authCode: "c1" }), code("signin_invalid"));
  let answer: Record<string, unknown> = {};
  const revoked: string[] = [];
  const route: Route = (u, init) => {
    if (u.host !== "oauth2.googleapis.com") return undefined;
    if (u.pathname === "/revoke") { revoked.push(String(init?.body)); return json({}); }
    const sent = new URLSearchParams(String(init?.body));
    assert.deepEqual([sent.get("code"), sent.get("client_id"), sent.get("client_secret"), sent.get("grant_type")], ["c1", "idonly-web.apps.googleusercontent.com", "s3cret", "authorization_code"]);
    return json(answer);
  };
  const f = fakeFetch([route, jwks]);
  const lb = make({ fetch: f.fetch, signIn: { google: [GCLIENT], googleCode: { clientId: "idonly-web", clientSecret: "s3cret" } } });
  const plain = await kit.signIdToken({ iss: "https://accounts.google.com", aud: "idonly-web.apps.googleusercontent.com", sub: SUB, exp: nowS() + 600 });
  answer = { id_token: plain, access_token: "at-1", refresh_token: "rt-1", scope: "openid" };
  assert.equal((await lb.signIn({ provider: "google", authCode: "c1" })).k, GK, "same K as the Credential Manager route");
  assert.deepEqual(revoked.sort(), ["token=at-1", "token=rt-1"]);
  revoked.length = 0;
  answer = { id_token: plain, access_token: "at-2", scope: "openid https://www.googleapis.com/auth/userinfo.email" };
  await assert.rejects(lb.signIn({ provider: "google", authCode: "c1" }), code("signin_email_refused"));
  assert.deepEqual(revoked, ["token=at-2"]);
  answer = { id_token: await kit.signIdToken({ iss: "https://accounts.google.com", aud: "idonly-web.apps.googleusercontent.com", sub: SUB, exp: nowS() + 600, email: EMAIL }), access_token: "at-3", scope: "openid" };
  await assert.rejects(lb.signIn({ provider: "google", authCode: "c1" }), code("signin_email_refused"));
  answer = { error: "invalid_grant" };
  await assert.rejects(lb.signIn({ provider: "google", authCode: "c1" }), code("signin_invalid"));
});

test("stop all others: older passes of the same K refused, the caller and newer logins survive", async () => {
  const lb = make();
  const phone = await signApple(lb, {receipts: [{ store: "apple", transactionId: "1001" }] });
  clock += 1000;
  const lost = await signApple(lb);
  const s = await lb.handoffStart({ deviceLabel: "PC" });
  await lb.handoffApprove(phone.pass, { slotId: s.slotId });
  await lb.handoffConfirm(phone.pass, { slotId: s.slotId });
  const pc = (await lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret })) as { pass: string };
  const stranger = await signGoogle(lb);
  clock += 2000;
  const r = await signApple(lb, { stopOthers: true });
  await assert.rejects(lb.check(phone.pass), code("pass_refused"), "the stolen phone's pass (older login)");
  await assert.rejects(lb.check(lost.pass), code("pass_refused"), "every older pass, also on the caller's device");
  await assert.rejects(lb.check(pc.pass), code("pass_refused"));
  assert.equal((await lb.check(r.pass)).k, K, "the pass of the stopping sign-in survives");
  assert.equal((await lb.check(stranger.pass)).k, GK, "other K untouched");
  clock += 25 * 3600_000;
  const renewed = (await lb.check(r.pass)).renewedPass!;
  assert.equal((await lb.check(renewed)).k, K, "renewal keeps the login start");
  const later = await signApple(lb);
  assert.equal((await lb.check(later.pass)).k, K, "a new login after the stop works");
});

test("SEC-058: a stop raced by an older pass: a copied store pass cannot re-date itself, and the stopping sign-in wins whatever the copy does", async () => {
  const lb = make();
  const stolen = await signApple(lb, { receipts: [{ store: "apple", transactionId: "1001" }] });
  clock += 25 * 3600_000;
  const renewed = (await lb.check(stolen.pass)).renewedPass!; // the thief keeps it fresh
  clock += 1000;
  const mine = await signApple(lb, { stopOthers: true });
  for (const p of [stolen.pass, renewed]) {
    await assert.rejects(lb.check(p), code("pass_refused"));
    await assert.rejects(lb.attachReceipt(p, []), code("pass_refused"));
  }
  clock += 1;
  assert.equal((await lb.check(mine.pass)).k, K, "nothing the old pass did moved notBefore past this sign-in");
  clock += 25 * 3600_000;
  const r2 = (await lb.check(mine.pass)).renewedPass!;
  assert.equal((await lb.check(r2)).k, K);
});

test("SEC-058 N1 (contract 1.15): a confirm opened before a stopOthers sign-in and issued after it gives a refused pass", async () => {
  const inner = new MemoryStorage(now);
  let duringConfirm: (() => Promise<unknown>) | undefined;
  storage = {
    get: async (key: string) => {
      const run = key.startsWith("slot:") ? duringConfirm : undefined;
      if (run) { duringConfirm = undefined; await run(); } // the person stops all others while the copied pass's confirm is on its way
      return inner.get(key);
    },
    put: (key: string, value: string, ttlMs: number) => inner.put(key, value, ttlMs),
    delete: (key: string) => inner.delete(key),
    take: (key: string) => inner.take(key),
    hit: (key: string, limit: number, windowMs: number) => inner.hit(key, limit, windowMs),
  } as unknown as MemoryStorage;
  const lb = make();
  const copied = await signApple(lb, { receipts: [{ store: "apple", transactionId: "1001" }] });
  const s = await lb.handoffStart({ deviceLabel: "thief" });
  await lb.handoffApprove(copied.pass, { slotId: s.slotId });
  let mine: Awaited<ReturnType<typeof signApple>> | undefined;
  duringConfirm = async () => { clock += 1000; mine = await signApple(lb, { stopOthers: true }); };
  await lb.handoffConfirm(copied.pass, { slotId: s.slotId });
  assert.ok(mine, "the stop ran inside the confirm");
  const minted = ((await lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret })) as { pass: string }).pass;
  await assert.rejects(lb.check(minted), code("pass_refused"), "it starts when its approver started, before the stop");
  await assert.rejects(lb.check(copied.pass), code("pass_refused"));
  const s2 = await lb.handoffStart({ deviceLabel: "my PC" });
  const entitled = (await lb.attachReceipt(mine!.pass, [{ store: "apple", transactionId: "1001" }])).pass;
  await lb.handoffApprove(entitled, { slotId: s2.slotId });
  await lb.handoffConfirm(entitled, { slotId: s2.slotId });
  const fresh = ((await lb.handoffTake({ slotId: s2.slotId, takeSecret: s2.takeSecret })) as { pass: string }).pass;
  assert.equal((await lb.check(fresh)).k, K, "a device the new sign-in approves lives");
});

test("1.16: a stop from a device that holds an account applies to that account only; a device with none stops whoever signs in", async () => {
  const lb = make();
  const meant = await signApple(lb); // the account the person means (K)
  const other = await signGoogle(lb); // another account (GK) with its own device
  clock += 1000;
  await assert.rejects(signGoogle(lb, { stopOthers: true, replaces: meant.pass, heldK: K }), code("account_mismatch"), "the sheet answered with another account");
  assert.equal((await lb.check(meant.pass)).k, K, "the held account's pass is not refused");
  assert.equal((await lb.check(other.pass)).k, GK, "the other account's devices are not stopped");
  assert.equal(await storage.get("notbefore:" + GK), undefined, "no notBefore written");
  assert.equal(await storage.get("notbefore:" + K), undefined);
  for (const forged of [GK.toUpperCase().replace(/./, "0"), "x", 7, {}]) {
    await assert.rejects(signGoogle(lb, { stopOthers: true, heldK: forged }), code("account_mismatch"), "a forged number only refuses the caller's own stop");
  }
  assert.equal((await lb.check(other.pass)).k, GK);
  const n = await lb.signInNonce();
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken({ nonce: await sha(n.nonce) }), nonce: n.nonce, stopOthers: true, heldK: GK }), code("account_mismatch"));
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken({ nonce: await sha(n.nonce) }), nonce: n.nonce }), code("signin_invalid"), "the nonce is spent as usual");
  const r = await signApple(lb, { stopOthers: true, replaces: meant.pass, heldK: K.toUpperCase() });
  await assert.rejects(lb.check(meant.pass), code("pass_refused"), "the matching stop stops the held account's older passes");
  assert.equal((await lb.check(r.pass)).k, K);
  assert.equal((await lb.check(other.pass)).k, GK, "another account is never touched");
  clock += 1000;
  const lost = await signGoogle(lb, { stopOthers: true }); // a new phone holds no account: the lost-phone case
  await assert.rejects(lb.check(other.pass), code("pass_refused"));
  assert.equal((await lb.check(lost.pass)).k, GK);
  const switched = await signGoogle(lb, { replaces: r.pass, heldK: undefined });
  assert.equal(switched.k, GK, "a plain sign-in over another account's pass stays an account switch");
});

test("1.17: handoff payloads and tags are stored and handed on unread, within their bounds; none means as before", async () => {
  const lb = make();
  const phone = await signApple(lb, { receipts: [{ store: "apple", transactionId: "1001" }] });
  const b = (n: number) => Buffer.alloc(n, 7).toString("base64url");
  for (const bad of [{ payload: b(1025), tag: b(32) }, { payload: b(4), tag: b(31) }, { payload: b(4) }, { tag: b(32) }, { payload: "not base64!", tag: b(32) }, { payload: 5, tag: b(32) }]) {
    await assert.rejects(lb.handoffStart({ deviceLabel: "PC", ...bad } as never), code("bad_request"));
  }
  const s = await lb.handoffStart({ deviceLabel: "PC", payload: b(1024), tag: b(32) } as never);
  assert.equal(s.qrPayload, "lbq1:" + s.slotId, "the server never builds the checked QR: it does not know the secret");
  const a = await lb.handoffApprove(phone.pass, { slotId: s.slotId }) as Record<string, unknown>;
  assert.deepEqual([a.payload, a.tag], [b(1024), b(32)]);
  await assert.rejects(lb.handoffConfirm(phone.pass, { slotId: s.slotId, payload: b(1), tag: b(33) } as never), code("bad_request"));
  await lb.handoffConfirm(phone.pass, { slotId: s.slotId, payload: "", tag: b(32) } as never);
  const t = await lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }) as Record<string, unknown>;
  assert.deepEqual([t.payload, t.tag], ["", b(32)]);
  const plain = await lb.handoffStart({ deviceLabel: "PC" });
  const pa = await lb.handoffApprove(phone.pass, { slotId: plain.slotId }) as Record<string, unknown>;
  assert.equal("payload" in pa || "tag" in pa, false, "a handoff without payloads answers exactly as before");
  await lb.handoffConfirm(phone.pass, { slotId: plain.slotId });
  assert.deepEqual(Object.keys(await lb.handoffTake({ slotId: plain.slotId, takeSecret: plain.takeSecret })).sort(), ["pass", "status"]);
});

test("1.17 N1: a checked slot taken with the cookie carrier is held until accept; held ends at its time; accept only after the held answer; a lost accept answer finds the slot gone", async () => {
  const lb = make();
  const phone = await signApple(lb, { receipts: [{ store: "apple", transactionId: "1001" }] });
  const b = (n: number) => Buffer.alloc(n, 7).toString("base64url");
  const ready = async () => {
    const s = await lb.handoffStart({ deviceLabel: "PC", payload: b(4), tag: b(32) } as never);
    await lb.handoffApprove(phone.pass, { slotId: s.slotId });
    await lb.handoffConfirm(phone.pass, { slotId: s.slotId, payload: b(2), tag: b(32) } as never);
    return { slotId: s.slotId, takeSecret: s.takeSecret, carrier: "cookie" };
  };
  const t = await ready();
  await assert.rejects(lb.handoffTake({ ...t, accept: true } as never), code("bad_request"), "accept before the held answer is refused");
  const held = await lb.handoffTake(t as never) as Record<string, unknown>;
  assert.deepEqual(held, { status: "ready", payload: b(2), tag: b(32) }, "the tags, no pass");
  assert.deepEqual(await lb.handoffTake(t as never), held, "asked again: the same held answer");
  const got = await lb.handoffTake({ ...t, accept: true } as never) as Record<string, unknown>;
  assert.equal(typeof got.pass, "string");
  await assert.rejects(lb.handoffTake({ ...t, accept: true } as never), code("slot_gone"), "a lost answer: the retry finds the slot gone");
  const t2 = await ready();
  await lb.handoffTake(t2 as never);
  assert.deepEqual(await lb.handoffTake({ ...t2, accept: false } as never), { status: "dropped" });
  await assert.rejects(lb.handoffTake({ ...t2, accept: true } as never), code("slot_gone"));
  const t3 = await ready();
  clock += 2 * 60_000;
  await lb.handoffTake(t3 as never);
  clock += 3 * 60_000 + 1;
  await assert.rejects(lb.handoffTake({ ...t3, accept: true } as never), code("slot_gone"), "held ends at the time set at start");
  const t4 = await ready();
  const bearer = await lb.handoffTake({ ...t4, carrier: "bearer" } as never) as Record<string, unknown>;
  assert.equal(typeof bearer.pass, "string", "bearer unchanged");
});

test("1.19: onPassEnded fires once at each of the four places, after the refusal; a throwing listener changes no answer; account_mismatch fires nothing", async () => {
  const lb = make();
  const events: unknown[] = [];
  lb.onPassEnded((e) => events.push(e));
  lb.onPassEnded(() => { throw new Error("product down"); });
  const phone = await signApple(lb, { receipts: [{ store: "apple", transactionId: "1001" }] });
  const other = await signApple(lb);
  const otherId = (await lb.check(other.pass)).passId;
  assert.deepEqual(await lb.refuse(phone.pass, otherId), { ok: true });
  assert.deepEqual(events, [{ k: K, passId: otherId }], "refuse");
  const kept = await signGoogle(lb);
  const keptId = (await lb.check(kept.pass)).passId;
  events.length = 0;
  const replacing = await signApple(lb, { replaces: kept.pass });
  assert.deepEqual(events, [{ k: GK, passId: keptId }], "the replaced pass, with its own k");
  events.length = 0;
  await assert.rejects(signGoogle(lb, { stopOthers: true, heldK: K }), code("account_mismatch"));
  assert.deepEqual(events, [], "a refused sign-in ends nothing");
  clock += 1000;
  const stopping = await signApple(lb, { stopOthers: true, heldK: K });
  assert.deepEqual(events, [{ k: K, allExcept: (await lb.check(stopping.pass)).passId }], "stopOthers");
  events.length = 0;
  const own = (await lb.check(stopping.pass)).passId;
  assert.deepEqual(await lb.signOut(stopping.pass), { ok: true });
  assert.deepEqual(events, [{ k: K, passId: own }], "signOut");
  await assert.rejects(lb.check(stopping.pass), code("pass_refused"), "the refusal was written before the event");
  void replacing;
});

test("SEC-061: signIn refuses the replaced pass in the same call; one that cannot be refused never fails the sign-in", async () => {
  const lb = make();
  const a = await signApple(lb);
  const b = await signGoogle(lb, { replaces: a.pass });
  await assert.rejects(lb.check(a.pass), code("pass_refused"), "the kept pass of another account is refused");
  assert.equal((await lb.check(b.pass)).k, GK);
  for (const junk of ["not-a-pass", "v1.x.y", a.pass, 42, "x".repeat(9000)]) {
    assert.equal((await signApple(lb, { replaces: junk })).k, K, "sign-in stands: " + String(junk).slice(0, 12));
  }
  clock += 15 * 86400_000;
  assert.equal((await signApple(lb, { replaces: b.pass })).k, K, "an expired replaced pass");
  const full = new MemoryStorage(now, 2);
  const tight = make({ storage: full });
  const n1 = await tight.signInNonce();
  const first = await tight.signIn({ provider: "apple", idToken: await appleToken({ nonce: await sha(n1.nonce) }), nonce: n1.nonce });
  const n2 = await tight.signInNonce();
  await full.put("filler", "1", 60_000);
  const second = await tight.signIn({ provider: "apple", idToken: await appleToken({ nonce: await sha(n2.nonce) }), nonce: n2.nonce, replaces: first.pass });
  assert.equal(second.k, K, "storage full: the replaced pass is not refused, the sign-in stands");
});

test("SEC-060: an Apple change of product inside a group lists the product the store states now; a ref is one per store and id; an unknown product is not listed", async () => {
  const lb = make();
  const r = await signApple(lb, { receipts: [{ store: "apple", transactionId: "1001" }] });
  assert.deepEqual(r.entitlements.map((e) => e.productId), ["monthly"]);
  kit.apple.transactions["1001"]!.productId = "yearly"; // upgraded: same originalTransactionId, the latest transaction is the new product
  clock += 11 * 60_000;
  assert.deepEqual((await lb.check(r.pass)).entitlements.map((e) => e.productId), ["yearly"], "not the product written in the pass");
  kit.apple.transactions["1005"] = { transactionId: "1005", originalTransactionId: "1001", productId: "yearly", bundleId: BUNDLE, expiresDate: clock + 365 * 86400_000, appAccountToken: K } as never;
  const again = await lb.attachReceipt(r.pass, [{ store: "apple", transactionId: "1005" }]);
  assert.deepEqual(again.entitlements.map((e) => e.productId), ["yearly"]);
  assert.equal((await lb.check(again.pass)).refs.length, 1, "the new receipt replaced the ref of the same contract");
  kit.apple.transactions["1001"]!.productId = "platinum"; // a product this configuration does not sell
  delete kit.apple.transactions["1005"];
  clock += 11 * 60_000;
  assert.deepEqual((await lb.check(again.pass)).entitlements, [], "an unknown product is not listed");
});

test("JWKS: an unknown key id refetches at most once a minute", async () => {
  const lb = make();
  await signApple(lb);
  const before = calls.filter((c) => c.includes("appleid.apple.com")).length;
  for (let i = 0; i < 5; i++) {
    const { nonce } = await lb.signInNonce();
    await assert.rejects(lb.signIn({ provider: "apple", idToken: await kit.signIdToken({ iss: "https://appleid.apple.com", aud: BUNDLE, sub: SUB, exp: nowS() + 600, nonce: await sha(nonce) }, "kid-random-" + i), nonce }), code("signin_invalid"));
  }
  clock += 61_000;
  const { nonce } = await lb.signInNonce();
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await kit.signIdToken({ iss: "https://appleid.apple.com", aud: BUNDLE, sub: SUB, exp: nowS() + 600, nonce: await sha(nonce) }, "kid-late"), nonce }), code("signin_invalid"));
  assert.equal(calls.filter((c) => c.includes("appleid.apple.com")).length - before, 1);
});

test("storage full: anonymous writes answer rate_limited; notBefore is compared in ms", async () => {
  storage = new MemoryStorage(now, 4);
  const lb = make();
  const h = createHandler(lb, { prefix: "/v1", origins: [] });
  const statuses: number[] = [];
  for (let i = 0; i < 4; i++) statuses.push((await h.handle(new Request("https://x/v1/handoff/start", { method: "POST", body: "{}" })))!.status);
  assert.deepEqual(statuses, [200, 200, 429, 429]);
  storage = new MemoryStorage(now);
  const lb2 = make();
  const a = await signApple(lb2);
  clock += 400;
  const b = await signApple(lb2);
  clock += 200;
  const kept = await signApple(lb2, { stopOthers: true });
  await assert.rejects(lb2.check(a.pass), code("pass_refused"));
  clock += 1;
  const c = await signApple(lb2);
  assert.equal((await lb2.check(c.pass)).k, K, "a login 1 ms after the stop works");
  assert.equal((await lb2.check(kept.pass)).k, K);
});

test("onNone fires when a device request shows no live entitlement", async () => {
  const lb = make();
  const seen: string[] = [];
  lb.onNone((k) => seen.push(k));
  lb.onNone(() => { throw new Error("listener bug"); });
  const r = await signApple(lb, {receipts: [{ store: "apple", transactionId: "1001" }] });
  assert.deepEqual(seen, []);
  kit.apple.status["1001"] = 2;
  clock += 11 * 60_000;
  await lb.check(r.pass);
  assert.deepEqual(seen, [K]);
  assert.equal(lb.known(K), "none");
  assert.equal(lb.known("00000000-0000-4000-8000-000000000000"), "unknown");
});

test("handler: wire paths, cookie carrier with Origin check, renewal header, signout, error bodies", async () => {
  const lb = make();
  const h = createHandler(lb, { prefix: "/auth/v1", origins: ["https://app.example"] });
  const post = (path: string, body: unknown, headers: Record<string, string> = {}) => h.handle(new Request("https://api.example/auth/v1/" + path, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) }));
  const { nonce } = (await (await post("signin/nonce", {}))!.json()) as { nonce: string };
  const si = await post("signin", { provider: "apple", idToken: await appleToken({ nonce: await sha(nonce) }), nonce, receipts: [{ store: "apple", transactionId: "1001" }] });
  assert.equal(si!.status, 200);
  const phone = (await si!.json()) as { pass: string };
  const st = (await (await post("handoff/start", { deviceLabel: "Browser" }))!.json()) as { slotId: string; takeSecret: string };
  const bearer = { authorization: "Bearer " + phone.pass };
  assert.equal((await post("handoff/approve", { slotId: st.slotId }, bearer))!.status, 200);
  assert.equal((await post("handoff/confirm", { slotId: st.slotId }, bearer))!.status, 200);
  const refused = await post("handoff/take", { slotId: st.slotId, takeSecret: st.takeSecret, carrier: "cookie" }, { origin: "https://evil.example" });
  assert.equal(refused!.status, 403);
  assert.deepEqual(await refused!.json(), { error: "origin_refused" });
  const take = await post("handoff/take", { slotId: st.slotId, takeSecret: st.takeSecret, carrier: "cookie" }, { origin: "https://app.example" });
  assert.deepEqual(await take!.json(), { status: "ready" });
  const setCookie = take!.headers.get("set-cookie")!;
  assert.match(setCookie, /^__Host-lb_pass=v1\.k1\.[^;]+; Path=\/; Max-Age=1209600; HttpOnly; Secure; SameSite=Strict$/);
  const cookie = setCookie.split(";")[0]!;
  const own = new Request("https://api.example/app/items", { headers: { cookie, origin: "https://app.example" } });
  assert.equal((await h.authenticate(own)).k, K);
  // Contract 1.9 section 4. request.url is what a TLS-terminating proxy hands on (http://), never the configured https:// origin.
  const behindProxy = (headers: Record<string, string>, method = "GET") => h.authenticate(new Request("http://192.168.1.2:18872/app/items", { method, headers: { cookie, ...headers } }));
  assert.equal((await behindProxy({ "sec-fetch-site": "same-origin" })).k, K, "same-origin GET behind a proxy");
  assert.equal((await behindProxy({ "sec-fetch-site": "same-origin" }, "HEAD")).k, K, "same-origin HEAD behind a proxy");
  assert.equal((await behindProxy({})).k, K, "a browser without Fetch Metadata");
  assert.equal((await behindProxy({ "sec-fetch-site": "none" })).k, K, "typed address or bookmark");
  assert.equal((await behindProxy({ "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" })).k, K, "top-level navigation from a link");
  assert.equal((await behindProxy({ origin: "https://app.example" }, "POST")).k, K, "POST with an allowed Origin behind a proxy");
  await assert.rejects(behindProxy({ "sec-fetch-site": "same-origin" }, "POST"), code("origin_refused"), "no-Origin POST");
  await assert.rejects(behindProxy({}, "DELETE"), code("origin_refused"), "no-Origin DELETE");
  await assert.rejects(behindProxy({ "sec-fetch-site": "same-site", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty" }), code("origin_refused"), "sibling subdomain fetch");
  await assert.rejects(behindProxy({ "sec-fetch-site": "cross-site", "sec-fetch-mode": "no-cors", "sec-fetch-dest": "image" }), code("origin_refused"), "cross-site subresource GET");
  await assert.rejects(behindProxy({ "sec-fetch-site": "same-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "iframe" }), code("origin_refused"), "a framed navigation is not top-level");
  await assert.rejects(behindProxy({ origin: "https://evil.example" }), code("origin_refused"), "Origin not in the list, even on GET");
  await assert.rejects(behindProxy({ origin: "null" }), code("origin_refused"), "opaque Origin");
  await assert.rejects(h.authenticate(new Request("https://app.example/app/items", { headers: { cookie, origin: "https://evil.example", "sec-fetch-site": "same-origin" } })), code("origin_refused"), "a present Origin decides, not Sec-Fetch-Site");
  clock += 25 * 3600_000;
  const renewed = await h.authenticate(new Request("https://api.example/app/items", { headers: bearer }));
  assert.ok(renewed.headers.get("login-billing-pass"));
  const so = await post("signout", {}, { cookie, origin: "https://app.example" });
  assert.match(so!.headers.get("set-cookie")!, /Max-Age=0/);
  await assert.rejects(h.authenticate(own), code("pass_refused"));
  assert.equal(await post("stop-all-others", {}, bearer), undefined, "the pass-authenticated route is gone (SEC-058)");
  const dead = await post("refuse", { passId: "x" }, { cookie, origin: "https://app.example" });
  assert.deepEqual([dead!.status, await dead!.json()], [401, { error: "pass_refused" }]);
  assert.match(dead!.headers.get("set-cookie")!, /^__Host-lb_pass=; .*Max-Age=0/, "a dead cookie pass is cleared");
  assert.match(h.errorResponse("pass_expired", own).headers.get("set-cookie") ?? "", /Max-Age=0/, "products clear it through errorResponse too");
  const lowered = await post("handoff/approve", { slotId: st.slotId }, { authorization: "bearer " + phone.pass });
  assert.equal(lowered!.status, 410, "Bearer scheme is case-insensitive");
  assert.equal(await h.handle(new Request("https://api.example/other", { method: "POST" })), undefined);
  assert.equal(await post("nope", {}), undefined);
  const bad = await h.handle(new Request("https://api.example/auth/v1/signin", { method: "POST", body: "not json" }));
  assert.deepEqual([bad!.status, await bad!.json()], [400, { error: "bad_request" }]);
});
