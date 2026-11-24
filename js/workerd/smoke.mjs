// Runs the bundled server part under workerd (miniflare): K vector, sign-in with a server nonce (RS256 + AES-GCM pass),
// a full QR handoff to a cookie pass with the Origin check, stop all others as a sign-in (1.14) and sign-out; from 1.20 on the
// library's Durable Object storage: one-use nonce under parallel requests, a one-use proof code, and per-kind budgets.
import { build } from "esbuild";
import { Miniflare } from "miniflare";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, createPrivateKey, randomBytes, sign } from "node:crypto";
import { createTestKit } from "../dist/testing/index.js";
import { deriveKWith } from "../dist/server/index.js";

// What leaves the Worker (provider keys, the token endpoint) is answered by the test kit on this side, after workerd's own fetch checked it.
const kit = await createTestKit();
/** What reached the stores from inside the Worker: host and whether a bearer went along. */
const storeCalls = [];

const out = await build({ entryPoints: [new URL("./worker.js", import.meta.url).pathname], bundle: true, format: "esm", platform: "neutral", write: false, conditions: ["worker", "browser"] });
const mf = new Miniflare({
  modules: true, script: out.outputFiles[0].text, compatibilityDate: "2026-01-01", durableObjects: { LB_STORAGE: "LBStorage" },
  bindings: { APPLE_WEB_KEY: kit.webClients().apple.privateKey, STORES_JSON: JSON.stringify({ apple: kit.appleStore("dev.example.app"), google: kit.googleStore("dev.example.app") }) },
  outboundService: async (request) => {
    const u = new URL(request.url);
    if (u.host.startsWith("api.storekit") || u.host === "androidpublisher.googleapis.com") storeCalls.push({ host: u.host, bearer: /^Bearer ./.test(request.headers.get("authorization") ?? "") });
    // A store answer that redirects: the server part must refuse it, never follow it.
    if (u.pathname.endsWith("/transactions/2003")) return new Response(null, { status: 302, headers: { location: "https://evil.example/" } });
    return kit.fetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers), body: request.method === "POST" ? await request.text() : undefined });
  },
});
const post = async (path, body, headers = {}) => mf.dispatchFetch("https://x/auth/v1/" + path, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });
try {
  const vectors = JSON.parse(readFileSync(new URL("../../vectors/k.json", import.meta.url), "utf8"));
  const c = vectors.cases[0];
  assert.equal((await (await mf.dispatchFetch("https://x/k?s=" + encodeURIComponent(c.subject))).json()).k, c.k, "deriveK under workerd");
  const { nonce } = await (await post("signin/nonce", {})).json();
  const { idToken } = await (await mf.dispatchFetch("https://x/demo-token?nonce=" + nonce)).json();
  const si = await post("signin", { provider: "apple", idToken, nonce, deviceLabel: "Phone" });
  assert.equal(si.status, 200, "sign-in under workerd");
  const phone = (await si.json()).pass;
  const bearer = { authorization: "Bearer " + phone };
  const s = await (await post("handoff/start", { deviceLabel: "Edge" })).json();
  assert.match(s.shortCode, /^[0-9A-Z]{4}-[0-9A-Z]{4}$/);
  assert.deepEqual(await (await post("handoff/take", { slotId: s.slotId, takeSecret: s.takeSecret })).json(), { status: "pending" });
  assert.equal((await post("handoff/approve", { shortCode: s.shortCode }, bearer)).status, 200);
  assert.equal((await post("handoff/confirm", { slotId: s.slotId }, bearer)).status, 200);
  const take = await post("handoff/take", { slotId: s.slotId, takeSecret: s.takeSecret, carrier: "cookie" }, { origin: "https://app.example" });
  assert.deepEqual(await take.json(), { status: "ready" });
  const cookie = take.headers.get("set-cookie").split(";")[0];
  assert.match(cookie, /^__Host-lb_pass=v1\./);
  assert.equal((await post("handoff/approve", { slotId: s.slotId }, { cookie, origin: "https://app.example" })).status, 403, "a handoff pass is not a store device");
  const n2 = (await (await post("signin/nonce", {})).json()).nonce;
  const t2 = (await (await mf.dispatchFetch("https://x/demo-token?nonce=" + n2)).json()).idToken;
  assert.equal((await post("signin", { provider: "apple", idToken: t2, nonce: n2, stopOthers: true, replaces: phone })).status, 200, "stop all others is a sign-in");
  assert.equal((await post("stop-all-others", {}, bearer)).status, 404, "the pass-authenticated route is gone");
  const dead = await post("signout", {}, { cookie, origin: "https://app.example" });
  assert.equal(dead.status, 401);
  assert.match(dead.headers.get("set-cookie") ?? "", /Max-Age=0/);
  assert.equal((await post("signin", { provider: "nope", idToken: "x" })).status, 401);
  // 1.20 on the Durable Object storage: of two parallel sign-ins with one nonce exactly one passes (take inside the object).
  const n3 = (await (await post("signin/nonce", {})).json()).nonce;
  const t3 = (await (await mf.dispatchFetch("https://x/demo-token?nonce=" + n3)).json()).idToken;
  const both = await Promise.all([post("signin", { provider: "apple", idToken: t3, nonce: n3 }), post("signin", { provider: "apple", idToken: t3, nonce: n3 })]);
  assert.deepEqual(both.map((r) => r.status).sort(), [200, 401], "one nonce, one sign-in");
  const p3 = (await both.find((r) => r.status === 200).json()).pass;
  // A proof code is one use.
  const proof = await (await post("prove/start", { audience: "https://home.example", nonce: "smoke-nonce" }, { authorization: "Bearer " + p3 })).json();
  assert.equal((await post("prove/take", { code: proof.code, audience: "https://home.example", nonce: "smoke-nonce" })).status, 200);
  assert.equal((await post("prove/take", { code: proof.code, audience: "https://home.example", nonce: "smoke-nonce" })).status, 410);
  // 1.21: the per-caller limit is counted in the storage object, so parallel requests over isolates are all counted (prove/take: 30 a minute).
  const burst = await Promise.all(Array.from({ length: 120 }, () => post("prove/take", { code: "AAAAAAAAAAAAAAAAAAAAAA", audience: "https://home.example", nonce: "smoke-nonce" }, { "cf-connecting-ip": "203.0.113.9" })));
  assert.equal(burst.filter((r) => r.status === 429).length, 90, "exactly the requests over the limit are refused");
  // The nonce budget (40 in this worker) fills: rate_limited for nonces only; a handoff slot can still be made.
  let status = 200;
  for (let i = 0; i < 45 && status === 200; i++) status = (await post("signin/nonce", {})).status;
  assert.equal(status, 429, "a full kind answers rate_limited");
  assert.equal((await post("handoff/start", { deviceLabel: "Edge" })).status, 200, "other kinds are not pushed out");
  // 1.21: the whole web sign-in under workerd, the code exchange included (0.10.0-0.12.0 passed this smoke without ever running it).
  const ret = "http://127.0.0.1:53111/Qm9vdHN0cmFwUmV0dXJuUGF0aA";
  const secret = "smoke-device-secret-0123456789";
  const web = (path, body, headers = {}) => mf.dispatchFetch("https://x/web/v1/" + path, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });
  for (const provider of ["google", "apple"]) {
    const ws = await (await web("websignin/start", { provider, return: ret, secretHash: createHash("sha256").update(secret).digest("hex") })).json();
    const back = new URL(await kit.signInAtProvider(ws.providerUrl, { sub: "smoke-web-subject" }));
    const cb = await mf.dispatchFetch("https://x/web/v1/websignin/callback" + back.search, { redirect: "manual" });
    assert.equal(cb.status, 302, provider + ": the callback redirects");
    const loc = cb.headers.get("location");
    assert.ok(loc.startsWith(ret + "?result="), provider + ": with a result, so the code exchange ran under workerd: " + loc.replace(/result=[^&]+/, "result=…"));
    const wt = await web("websignin/take", { loginId: ws.loginId, secret, resultCode: new URL(loc).searchParams.get("result") });
    assert.equal(wt.status, 200);
    const signed = (await wt.json()).pass;
    assert.equal((await (await web("check", {}, { authorization: "Bearer " + signed })).json()).kind, "signed");
  }
  // 1.21: store asking on workerd (Apple live and ended, a redirect refused; Play subscription and one-time live and ended), the bearer present.
  const K = await deriveKWith(new Uint8Array(32).fill(7), "apple", "store-subject");
  const day = 86_400_000;
  for (const [id, status, expires] of [["2001", 1, Date.now() + 30 * day], ["2002", 2, Date.now() - day], ["2003", 1, Date.now() + 30 * day]]) {
    kit.apple.transactions[id] = { transactionId: id, originalTransactionId: id, productId: "monthly", bundleId: "dev.example.app", appAccountToken: K, type: "Auto-Renewable Subscription", expiresDate: expires };
    kit.apple.status[id] = status;
  }
  kit.google.subscriptions["g-sub-live"] = { subscriptionState: "SUBSCRIPTION_STATE_ACTIVE", lineItems: [{ productId: "monthly", expiryTime: new Date(Date.now() + 30 * day).toISOString() }], externalAccountIdentifiers: { obfuscatedExternalAccountId: K }, acknowledgementState: "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED" };
  kit.google.products["g-unlock-live"] = { productId: "unlock", purchaseState: 0, acknowledgementState: 1, obfuscatedExternalAccountId: K };
  kit.google.products["g-unlock-ended"] = { productId: "unlock", purchaseState: 1, acknowledgementState: 1, obfuscatedExternalAccountId: K };
  const store = (path, body, headers = {}) => mf.dispatchFetch("https://x/store/v1/" + path, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });
  const sn = (await (await store("signin/nonce", {})).json()).nonce;
  const sTok = await kit.appleIdToken({ aud: "dev.example.app", sub: "store-subject", nonce: sn });
  const sIn = await store("signin", { provider: "apple", idToken: sTok, nonce: sn, receipts: [
    { store: "apple", transactionId: "2001" }, { store: "apple", transactionId: "2002" }, { store: "apple", transactionId: "2003" },
    { store: "google", productId: "monthly", purchaseToken: "g-sub-live" }, { store: "google", productId: "unlock", purchaseToken: "g-unlock-live" }, { store: "google", productId: "unlock", purchaseToken: "g-unlock-ended" },
  ] });
  assert.equal(sIn.status, 200, "store sign-in under workerd");
  const sBody = await sIn.json();
  assert.deepEqual(sBody.receiptResults.map((r) => r.result), ["attached", "ended", "store_unreachable", "attached", "attached", "ended"]);
  assert.ok(storeCalls.some((c) => c.host.startsWith("api.storekit")) && storeCalls.some((c) => c.host === "androidpublisher.googleapis.com"), "both stores were asked");
  assert.ok(storeCalls.every((c) => c.bearer), "every store call carried its bearer");
  // Receipts on their own (attachReceipt) under workerd too.
  const rc = await store("receipt", { receipts: [{ store: "apple", transactionId: "2001" }] }, { authorization: "Bearer " + sBody.pass });
  assert.equal(rc.status, 200);
  assert.deepEqual((await rc.json()).receiptResults.map((r) => r.result), ["attached"]);
  // 1.47 keyholes under workerd: a parent starts, a child is added by the parent's add and then removed by "others"; a replay is refused.
  const kv = JSON.parse(readFileSync(new URL("../../vectors/keyholes/cases.json", import.meta.url), "utf8"));
  const dev = (k) => createPrivateKey({ key: Buffer.concat([Buffer.from("3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420", "hex"), Buffer.from(k.d, "base64url")]), format: "der", type: "pkcs8" });
  // 1.48: low s, as every part signs (the server refuses the high-s twin).
  const N = BigInt("0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
  const signB64 = (key, text) => {
    const b = sign("sha256", Buffer.from(text), { key, dsaEncoding: "ieee-p1363" });
    const s = BigInt("0x" + b.subarray(32).toString("hex"));
    return (s > N / 2n ? Buffer.concat([b.subarray(0, 32), Buffer.from((N - s).toString(16).padStart(64, "0"), "hex")]) : b).toString("base64url");
  };
  const kreq = (who, route, body, n = randomBytes(16).toString("base64url")) => {
    const path = "/kh/v1/keys/" + route, bytes = Buffer.from(JSON.stringify(body)), t = Date.now(), pub = kv.keys[who].pub;
    const text = ["lbk1", "req", kv.appId, pub, "POST", path, createHash("sha256").update(bytes).digest("base64url"), "https://x", String(t), n].join("\n");
    return { path, init: { method: "POST", headers: { "login-billing-key": `v1 k=${pub} t=${t} n=${n} s=${signB64(dev(kv.keys[who]), text)}` }, body: bytes } };
  };
  const kcall = async (who, route, body, n) => { const r = kreq(who, route, body, n); const res = await mf.dispatchFetch("https://x" + r.path, r.init); return { status: res.status, body: await res.json() }; };
  const started = await kcall("parent", "start", { role: "parent" });
  assert.equal(started.status, 200, "keyholes start under workerd");
  assert.equal((await kcall("parent", "start", { role: "parent" })).body.error, "already_in_entry");
  const add = { key: kv.keys.child.pub, role: "child", issued: Date.now(), signer: kv.keys.parent.pub };
  add.s = signB64(dev(kv.keys.parent), ["lbk1", "add", kv.appId, add.key, add.role, String(add.issued), add.signer].join("\n"));
  assert.deepEqual(await kcall("child", "accept", { add }), { status: 200, body: { entry: started.body.entry, role: "child" } });
  assert.equal((await kcall("child", "accept", { add })).body.error, "add_used");
  const kn = randomBytes(16).toString("base64url");
  assert.equal((await kcall("child", "others", {}, kn)).body.error, "not_parent");
  assert.equal((await kcall("child", "others", {}, kn)).body.error, "key_replayed");
  assert.deepEqual((await kcall("parent", "others", {})).body, { removed: 1 });
  assert.equal((await kcall("child", "leave", {})).body.error, "not_signed_in");
  console.log("workerd smoke: ok");
} finally {
  await mf.dispose();
}
