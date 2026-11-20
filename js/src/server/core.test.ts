import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createLoginBilling, createHandler, MemoryStorage, LoginBillingError, deriveKWith, type LoginBillingConfig, type Credited } from "./index.js";
import { appleJws, ecPem, fakeFetch, idToken, json, rsaKeys, SUB, EMAIL, NAME, type Route } from "../testing/fixtures.js";

const KKEY = new Uint8Array(32).fill(7);
const PASSKEY = new Uint8Array(32).fill(9);
const BUNDLE = "dev.example.app";
const GCLIENT = "123-web.apps.googleusercontent.com";
const rsa = await rsaKeys();
const googleSa = await rsaKeys();
const appleKey = await ecPem();
const K = await deriveKWith(KKEY, "apple", SUB);
const GK = await deriveKWith(KKEY, "google", SUB);

let clock = Date.parse("2026-11-20T00:00:00Z");
const now = () => clock;
const nowS = () => Math.floor(clock / 1000);

/** Mutable store state the fake Apple/Google servers answer from. */
type World = { apple: Record<string, Record<string, unknown>>; status: Record<string, number>; gsub: Record<string, Record<string, unknown>>; gprod: Record<string, Record<string, unknown>>; down: boolean };
let world: World;

const jwks: Route = (u) => (u.host === "appleid.apple.com" || u.host === "www.googleapis.com") ? json({ keys: [{ ...rsa.jwk, kid: "kid1", alg: "RS256", use: "sig" }] }) : undefined;
const apple: Route = (u) => {
  if (!u.host.startsWith("api.storekit")) return undefined;
  if (world.down) return new Response("", { status: 503 });
  const sandbox = u.host.includes("sandbox");
  let m = u.pathname.match(/^\/inApps\/v1\/transactions\/(\d+)$/);
  if (m) { const tx = world.apple[m[1]!]; return tx && !sandbox === !tx.sandbox ? json({ signedTransactionInfo: appleJws(tx) }) : json({}, 404); }
  m = u.pathname.match(/^\/inApps\/v1\/subscriptions\/(\d+)$/);
  if (m) {
    const tx = Object.values(world.apple).find((t) => t.originalTransactionId === m![1]);
    if (!tx || !sandbox !== !tx.sandbox) return json({}, 404);
    return json({ data: [{ subscriptionGroupIdentifier: "g", lastTransactions: [{ originalTransactionId: m[1], status: world.status[m[1]!] ?? 1, signedTransactionInfo: appleJws(tx), signedRenewalInfo: appleJws({ gracePeriodExpiresDate: clock + 3 * 86400_000 }) }] }] });
  }
  return undefined;
};
const google: Route = (u, init) => {
  if (u.host === "oauth2.googleapis.com") return json({ access_token: "at", expires_in: 3600 });
  if (u.host !== "androidpublisher.googleapis.com") return undefined;
  if (world.down) return new Response("", { status: 503 });
  const p = decodeURIComponent(u.pathname);
  let m = p.match(/purchases\/subscriptionsv2\/tokens\/(.+)$/);
  if (m) return world.gsub[m[1]!] ? json(world.gsub[m[1]!]) : json({}, 404);
  m = p.match(/purchases\/(subscriptions|products)\/([^/]+)\/tokens\/(.+):(acknowledge|consume)$/);
  if (m && init?.method === "POST") {
    const rec = m[1] === "subscriptions" ? world.gsub[m[3]!] : world.gprod[m[3]!];
    if (!rec) return json({}, 404);
    if (m[4] === "acknowledge") rec[m[1] === "subscriptions" ? "acknowledgementState" : "acknowledgementState"] = m[1] === "subscriptions" ? "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED" : 1;
    else rec.consumptionState = 1;
    return json({});
  }
  m = p.match(/purchases\/products\/([^/]+)\/tokens\/(.+)$/);
  if (m) return world.gprod[m[2]!] ? json(world.gprod[m[2]!]) : json({}, 404);
  return undefined;
};

let storage: MemoryStorage;
let calls: string[];
let credits: [string, Credited][];

function make(extra: Partial<LoginBillingConfig> = {}) {
  const f = fakeFetch([jwks, apple, google]);
  calls = f.calls;
  return createLoginBilling({
    signIn: { apple: [BUNDLE], google: [GCLIENT] },
    stores: { apple: { bundleId: BUNDLE, issuerId: "iss", keyId: "KEY1", privateKey: appleKey }, google: { packageName: "dev.example.app", serviceAccount: { client_email: "sa@example.iam.gserviceaccount.com", private_key: googleSa.pem } } },
    products: [
      { productId: "monthly", store: "apple", kind: "subscription" },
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

const appleToken = (claims: Record<string, unknown> = {}) => idToken(rsa.pair.privateKey, { iss: "https://appleid.apple.com", aud: BUNDLE, sub: SUB, exp: nowS() + 600, iat: nowS(), email: EMAIL, ...claims });
const googleToken = (claims: Record<string, unknown> = {}) => idToken(rsa.pair.privateKey, { iss: "https://accounts.google.com", aud: GCLIENT, sub: SUB, exp: nowS() + 600, email: EMAIL, name: NAME, picture: "https://example.com/p.png", ...claims });
const code = (c: string) => (e: unknown) => e instanceof LoginBillingError && e.code === c;

beforeEach(() => {
  clock = Date.parse("2026-11-20T00:00:00Z");
  storage = new MemoryStorage(now);
  credits = [];
  world = {
    apple: {
      "1001": { transactionId: "1001", originalTransactionId: "1001", productId: "monthly", bundleId: BUNDLE, type: "Auto-Renewable Subscription", expiresDate: clock + 20 * 86400_000, appAccountToken: K.toUpperCase() },
      "1002": { transactionId: "1002", originalTransactionId: "1002", productId: "unlock", bundleId: BUNDLE, type: "Non-Consumable" },
      "1003": { transactionId: "1003", originalTransactionId: "1003", productId: "coins", bundleId: BUNDLE, type: "Consumable", quantity: 3, appAccountToken: K },
      "1004": { transactionId: "1004", originalTransactionId: "1004", productId: "monthly", bundleId: BUNDLE, appAccountToken: "11111111-1111-4111-8111-111111111111" },
      "2001": { transactionId: "2001", originalTransactionId: "2001", productId: "monthly", bundleId: BUNDLE, expiresDate: clock + 86400_000, sandbox: true, appAccountToken: K },
    },
    status: {},
    gsub: { "gtok-sub": { subscriptionState: "SUBSCRIPTION_STATE_ACTIVE", acknowledgementState: "ACKNOWLEDGEMENT_STATE_PENDING", lineItems: [{ productId: "monthly", expiryTime: new Date(clock + 30 * 86400_000).toISOString() }], externalAccountIdentifiers: { obfuscatedExternalAccountId: GK } } },
    gprod: {
      "gtok-unlock": { purchaseState: 0, acknowledgementState: 0, obfuscatedExternalAccountId: GK },
      "gtok-coins": { purchaseState: 0, consumptionState: 0, acknowledgementState: 0, orderId: "GPA.1", quantity: 2, obfuscatedExternalAccountId: GK },
    },
    down: false,
  };
});

test("sign-in reads the subject only and derives K; no receipt = no entitlement", async () => {
  const lb = make();
  const r = await lb.signIn({ provider: "apple", idToken: await appleToken(), deviceLabel: "iPhone" });
  assert.equal(r.k, K);
  assert.equal(r.purchaseMark, K);
  assert.deepEqual(r.entitlements, []);
  assert.equal(await lb.deriveK("apple", SUB), K);
  assert.equal(lb.known(K), "none");
});

test("id token checks: audience, issuer, expiry, nonce (raw or sha256), signature", async () => {
  const lb = make();
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken({ aud: "other" }) }), code("signin_invalid"));
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken({ iss: "https://evil" }) }), code("signin_invalid"));
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken({ exp: nowS() - 120 }) }), code("signin_invalid"));
  await assert.rejects(lb.signIn({ provider: "google", idToken: await googleToken({ nonce: "n1" }), nonce: "n2" }), code("signin_invalid"));
  assert.equal((await lb.signIn({ provider: "google", idToken: await googleToken({ nonce: "n1" }), nonce: "n1" })).k, GK);
  const hashed = "8a0d1d77ff6e3c88a40fd25aea2e6a7a4c96f1b1fd3d5b0f5d67e0b2c4e2c2a1";
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken({ nonce: hashed }), nonce: "x" }), code("signin_invalid"));
  const good = await appleToken();
  await assert.rejects(lb.signIn({ provider: "apple", idToken: good.slice(0, -4) + "AAAA" }), code("signin_invalid"));
  await assert.rejects(lb.signIn({ provider: "facebook" as never, idToken: good }), code("signin_invalid"));
  await assert.rejects(lb.signIn({ provider: "constructor" as never, idToken: good }), code("signin_invalid"));
});

test("Apple subscription receipt: mark matches (case-insensitive), entitlement listed, status 4 = grace", async () => {
  const lb = make();
  const r = await lb.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "1001" }] });
  assert.deepEqual(r.entitlements.map((e) => [e.productId, e.kind, e.store]), [["monthly", "subscription", "apple"]]);
  assert.equal(lb.known(K), "active");
  world.status["1001"] = 4;
  clock += 11 * 60_000;
  const c = await lb.check(r.pass);
  assert.equal(c.entitlements[0]!.expiresAt, new Date(clock + 3 * 86400_000).toISOString());
  world.status["1001"] = 2;
  clock += 11 * 60_000;
  assert.deepEqual((await lb.check(r.pass)).entitlements, []);
});

test("receipt of another account is refused; sandbox is found after production", async () => {
  const lb = make();
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "1004" }] }), code("receipt_other_account"));
  const r = await lb.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "2001" }] });
  assert.equal(r.entitlements.length, 1);
  await assert.rejects(lb.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "9999" }] }), code("receipt_invalid"));
});

test("Apple one-time: alive until revoked; unmarked purchase accepted", async () => {
  const lb = make();
  const r = await lb.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "1002" }] });
  assert.deepEqual(r.entitlements.map((e) => e.kind), ["one_time"]);
  world.apple["1002"]!.revocationDate = clock;
  clock += 11 * 60_000;
  assert.deepEqual((await lb.check(r.pass)).entitlements, []);
});

test("consumables: credit is awaited and idempotent by purchaseId; refused without the callback", async () => {
  const lb = make();
  const r = await lb.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "1003" }] });
  assert.deepEqual(r.credited, [{ purchaseId: "apple:1003", productId: "coins", quantity: 3 }]);
  const g = await lb.signIn({ provider: "google", idToken: await googleToken(), receipts: [{ store: "google", productId: "coins", purchaseToken: "gtok-coins" }] });
  assert.deepEqual(g.credited, [{ purchaseId: "google:GPA.1", productId: "coins", quantity: 2 }]);
  assert.equal(world.gprod["gtok-coins"]!.consumptionState, 1);
  assert.deepEqual(credits.map(([k, i]) => [k, i.purchaseId]), [[K, "apple:1003"], [GK, "google:GPA.1"]]);
  const order: string[] = [];
  const lb2 = make({ credit: async () => { order.push("credit"); } });
  world.gprod["gtok-coins"]!.consumptionState = 0;
  await lb2.signIn({ provider: "google", idToken: await googleToken(), receipts: [{ store: "google", productId: "coins", purchaseToken: "gtok-coins" }] });
  const consumeAt = calls.findIndex((c) => c.endsWith(":consume"));
  assert.ok(consumeAt > 0 && order.length === 1);
  const lb3 = make({ credit: undefined });
  await assert.rejects(lb3.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "1003" }] }), code("receipt_invalid"));
  const lb4 = make({ credit: async () => { throw new Error("db down"); } });
  world.gprod["gtok-coins"]!.consumptionState = 0;
  await assert.rejects(lb4.signIn({ provider: "google", idToken: await googleToken(), receipts: [{ store: "google", productId: "coins", purchaseToken: "gtok-coins" }] }));
  assert.equal(world.gprod["gtok-coins"]!.consumptionState, 0, "not consumed when crediting failed");
});

test("Google subscription and one-time: acknowledged after the mark check; other account refused", async () => {
  const lb = make();
  const r = await lb.signIn({ provider: "google", idToken: await googleToken(), receipts: [{ store: "google", productId: "monthly", purchaseToken: "gtok-sub" }, { store: "google", productId: "unlock", purchaseToken: "gtok-unlock" }] });
  assert.deepEqual(r.entitlements.map((e) => e.productId).sort(), ["monthly", "unlock"]);
  assert.equal(world.gsub["gtok-sub"]!.acknowledgementState, "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED");
  assert.equal(world.gprod["gtok-unlock"]!.acknowledgementState, 1);
  world.gsub["gtok-sub"]!.externalAccountIdentifiers = { obfuscatedExternalAccountId: K };
  world.gsub["gtok-sub"]!.acknowledgementState = "ACKNOWLEDGEMENT_STATE_PENDING";
  await assert.rejects(lb.signIn({ provider: "google", idToken: await googleToken(), receipts: [{ store: "google", productId: "monthly", purchaseToken: "gtok-sub" }] }), code("receipt_other_account"));
  assert.equal(world.gsub["gtok-sub"]!.acknowledgementState, "ACKNOWLEDGEMENT_STATE_PENDING", "not acknowledged for another account");
  world.gsub["gtok-sub"]!.externalAccountIdentifiers = { obfuscatedExternalAccountId: GK };
  world.gsub["gtok-sub"]!.subscriptionState = "SUBSCRIPTION_STATE_CANCELED";
  clock += 11 * 60_000;
  assert.equal((await lb.check(r.pass)).entitlements.length, 2, "canceled keeps access until expiry");
  clock += 31 * 86400_000;
  await assert.rejects(lb.check(r.pass), code("pass_expired"));
});

test("pass lifetime: renewed after 24 h, expires 14 days after the last renewal, refused ids", async () => {
  const lb = make();
  const r = await lb.signIn({ provider: "apple", idToken: await appleToken() });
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
  const r = await lb.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "1001" }] });
  world.down = true;
  clock += 11 * 60_000;
  assert.equal((await lb.check(r.pass)).entitlements.length, 1, "last answer");
  const fresh = make();
  assert.equal((await fresh.check(r.pass)).entitlements.length, 1, "unknown is served");
  await assert.rejects(fresh.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "1001" }] }), code("internal"));
});

test("billing off and exempt K: entitlements without any store call", async () => {
  const off = make({ billing: "off", stores: {} });
  const r = await off.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "1001" }] });
  assert.deepEqual(r.entitlements.map((e) => [e.productId, e.store]).sort(), [["monthly", "exempt"], ["unlock", "exempt"]]);
  const ex = make({ exemptK: [K], exemptProducts: ["monthly"] });
  const before = calls.length;
  const e = await ex.signIn({ provider: "apple", idToken: await appleToken() });
  assert.deepEqual(e.entitlements, [{ productId: "monthly", kind: "subscription", store: "exempt" }]);
  assert.equal(calls.filter((c, i) => i >= before && c.includes("storekit")).length, 0);
});

test("QR handoff: start, approve, confirm, take; the new pass has the same K and refs", async () => {
  const lb = make();
  const phone = await lb.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "1001" }] });
  const s = await lb.handoffStart({ deviceLabel: "Windows PC\u0007" });
  assert.match(s.shortCode, /^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
  assert.match(s.checkNumber, /^\d{2}$/);
  assert.equal(s.qrPayload, "lbq1:" + s.slotId);
  assert.deepEqual(await lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }), { status: "pending" });
  const a = await lb.handoffApprove(phone.pass, { shortCode: s.shortCode.toLowerCase().replace("-", " ") });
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
  const free = await lb.signIn({ provider: "apple", idToken: await appleToken() });
  const paid = await lb.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "1001" }] });
  const paid2 = await lb.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "1001" }] });
  const s = await lb.handoffStart({ deviceLabel: "Web" });
  await assert.rejects(lb.handoffApprove(free.pass, { slotId: s.slotId }), code("no_entitlement"));
  await assert.rejects(lb.handoffConfirm(paid.pass, { slotId: s.slotId }), code("slot_gone"), "confirm before approve");
  await lb.handoffApprove(paid.pass, { slotId: s.slotId });
  await assert.rejects(lb.handoffConfirm(paid2.pass, { slotId: s.slotId }), code("slot_gone"), "confirm by another pass");
  for (let i = 0; i < 4; i++) await assert.rejects(lb.handoffTake({ slotId: s.slotId, takeSecret: "AAAAAAAAAAAAAAAAAAAAAA" }), code("slot_gone"));
  assert.deepEqual(await lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }), { status: "pending" });
  await assert.rejects(lb.handoffTake({ slotId: s.slotId, takeSecret: "AAAAAAAAAAAAAAAAAAAAAA" }), code("slot_gone"));
  await assert.rejects(lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }), code("slot_gone"), "slot died after 5 wrong tries");
  for (let i = 0; i < 5; i++) await assert.rejects(lb.handoffApprove(paid.pass, { shortCode: "ZZZZ-ZZZ" + i }), code("slot_gone"));
  const s2 = await lb.handoffStart({});
  await assert.rejects(lb.handoffApprove(paid.pass, { shortCode: s2.shortCode }), code("rate_limited"));
  assert.equal((await lb.handoffApprove(paid2.pass, { shortCode: s2.shortCode })).slotId, s2.slotId, "other callers are not limited");
  clock += 6 * 60_000;
  await assert.rejects(lb.handoffConfirm(paid2.pass, { slotId: s2.slotId }), code("slot_gone"), "expired");
  const stranger = await lb.signIn({ provider: "google", idToken: await googleToken() });
  await assert.rejects(lb.refuse(stranger.pass, paid.pass.length ? (await lb.check(paid.pass)).pid : ""), code("bad_request"));
});

test("Google id-only route: code exchange, refusal on e-mail scope or claim, tokens revoked; off unless configured", async () => {
  const off = make();
  await assert.rejects(off.signIn({ provider: "google", authCode: "c1" }), code("signin_invalid"));
  let answer: Record<string, unknown> = {};
  const revoked: string[] = [];
  const route: Route = (u, init) => {
    if (u.host !== "oauth2.googleapis.com") return undefined;
    if (u.pathname === "/revoke") { revoked.push(String(init?.body)); return json({}); }
    const sent = new URLSearchParams(String(init?.body));
    assert.deepEqual([sent.get("code"), sent.get("client_id"), sent.get("client_secret"), sent.get("grant_type")], ["c1", "idonly-web", "s3cret", "authorization_code"]);
    return json(answer);
  };
  const f = fakeFetch([route, jwks]);
  const lb = make({ fetch: f.fetch, signIn: { google: [GCLIENT], googleCode: { clientId: "idonly-web", clientSecret: "s3cret" } } });
  const plain = await idToken(rsa.pair.privateKey, { iss: "https://accounts.google.com", aud: "idonly-web", sub: SUB, exp: nowS() + 600 });
  answer = { id_token: plain, access_token: "at-1", refresh_token: "rt-1", scope: "openid" };
  assert.equal((await lb.signIn({ provider: "google", authCode: "c1" })).k, GK, "same K as the Credential Manager route");
  assert.deepEqual(revoked.sort(), ["token=at-1", "token=rt-1"]);
  revoked.length = 0;
  answer = { id_token: plain, access_token: "at-2", scope: "openid https://www.googleapis.com/auth/userinfo.email" };
  await assert.rejects(lb.signIn({ provider: "google", authCode: "c1" }), code("signin_email_refused"));
  assert.deepEqual(revoked, ["token=at-2"]);
  answer = { id_token: await idToken(rsa.pair.privateKey, { iss: "https://accounts.google.com", aud: "idonly-web", sub: SUB, exp: nowS() + 600, email: EMAIL }), access_token: "at-3", scope: "openid" };
  await assert.rejects(lb.signIn({ provider: "google", authCode: "c1" }), code("signin_email_refused"));
  answer = { error: "invalid_grant" };
  await assert.rejects(lb.signIn({ provider: "google", authCode: "c1" }), code("signin_invalid"));
});

test("stop all others: older passes of the same K refused, the caller and newer logins survive", async () => {
  const lb = make();
  const phone = await lb.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "1001" }] });
  clock += 1000;
  const lost = await lb.signIn({ provider: "apple", idToken: await appleToken() });
  const s = await lb.handoffStart({ deviceLabel: "PC" });
  await lb.handoffApprove(phone.pass, { slotId: s.slotId });
  await lb.handoffConfirm(phone.pass, { slotId: s.slotId });
  const pc = (await lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret })) as { pass: string };
  const stranger = await lb.signIn({ provider: "google", idToken: await googleToken() });
  clock += 2000;
  const r = await lb.stopAllOthers(lost.pass);
  await assert.rejects(lb.check(phone.pass), code("pass_refused"), "the stolen phone's pass (older login)");
  await assert.rejects(lb.check(pc.pass), code("pass_refused"));
  assert.equal((await lb.check(r.pass)).k, K, "the caller's re-issued pass survives");
  assert.equal((await lb.check(stranger.pass)).k, GK, "other K untouched");
  clock += 25 * 3600_000;
  const renewed = (await lb.check(r.pass)).renewedPass!;
  assert.equal((await lb.check(renewed)).k, K, "renewal keeps the login start");
  const later = await lb.signIn({ provider: "apple", idToken: await appleToken() });
  assert.equal((await lb.check(later.pass)).k, K, "a new login after the stop works");
});

test("onNone fires when a device request shows no live entitlement", async () => {
  const lb = make();
  const seen: string[] = [];
  lb.onNone((k) => seen.push(k));
  lb.onNone(() => { throw new Error("listener bug"); });
  const r = await lb.signIn({ provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "1001" }] });
  assert.deepEqual(seen, []);
  world.status["1001"] = 2;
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
  const si = await post("signin", { provider: "apple", idToken: await appleToken(), receipts: [{ store: "apple", transactionId: "1001" }] });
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
  assert.match(setCookie, /^lb_pass=v1\.k1\.[^;]+; Path=\/; Max-Age=1209600; HttpOnly; Secure; SameSite=Strict$/);
  const cookie = setCookie.split(";")[0]!;
  const own = new Request("https://api.example/app/items", { headers: { cookie, origin: "https://app.example" } });
  assert.equal((await h.authenticate(own)).k, K);
  await assert.rejects(h.authenticate(new Request("https://api.example/app/items", { headers: { cookie } })), code("origin_refused"));
  await assert.rejects(h.authenticate(new Request("https://api.example/app/items", { headers: { cookie, "sec-fetch-site": "same-origin" } })), code("origin_refused"), "same-origin, but api.example is not an allowed origin");
  assert.equal((await h.authenticate(new Request("https://app.example/app/items", { headers: { cookie, "sec-fetch-site": "same-origin" } }))).k, K, "same-origin GET without Origin");
  await assert.rejects(h.authenticate(new Request("https://app.example/app/items", { headers: { cookie, "sec-fetch-site": "cross-site" } })), code("origin_refused"));
  clock += 25 * 3600_000;
  const renewed = await h.authenticate(new Request("https://api.example/app/items", { headers: bearer }));
  assert.ok(renewed.headers.get("login-billing-pass"));
  const so = await post("signout", {}, { cookie, origin: "https://app.example" });
  assert.match(so!.headers.get("set-cookie")!, /Max-Age=0/);
  await assert.rejects(h.authenticate(own), code("pass_refused"));
  assert.equal(await h.handle(new Request("https://api.example/other", { method: "POST" })), undefined);
  assert.equal(await post("nope", {}), undefined);
  const bad = await h.handle(new Request("https://api.example/auth/v1/signin", { method: "POST", body: "not json" }));
  assert.deepEqual([bad!.status, await bad!.json()], [400, { error: "bad_request" }]);
});
