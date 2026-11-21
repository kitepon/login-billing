// Runs the bundled server part under workerd (miniflare): K vector, sign-in with a server nonce (RS256 + AES-GCM pass),
// a full QR handoff to a cookie pass with the Origin check, stop all others as a sign-in (1.14) and sign-out; from 1.20 on the
// library's Durable Object storage: one-use nonce under parallel requests, a one-use proof code, and per-kind budgets.
import { build } from "esbuild";
import { Miniflare } from "miniflare";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { createTestKit } from "../dist/testing/index.js";

// What leaves the Worker (provider keys, the token endpoint) is answered by the test kit on this side, after workerd's own fetch checked it.
const kit = await createTestKit();

const out = await build({ entryPoints: [new URL("./worker.js", import.meta.url).pathname], bundle: true, format: "esm", platform: "neutral", write: false, conditions: ["worker", "browser"] });
const mf = new Miniflare({
  modules: true, script: out.outputFiles[0].text, compatibilityDate: "2026-01-01", durableObjects: { LB_STORAGE: "LBStorage" },
  bindings: { APPLE_WEB_KEY: kit.webClients().apple.privateKey },
  outboundService: async (request) => kit.fetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers), body: request.method === "POST" ? await request.text() : undefined }),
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
  assert.match(cookie, /^lb_pass=v1\./);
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
  console.log("workerd smoke: ok");
} finally {
  await mf.dispose();
}
