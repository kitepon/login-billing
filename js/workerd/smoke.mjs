// Runs the keyholes server part under workerd (miniflare): a parent starts, a browser's key is admitted as a child by the parent's add (keys/admit) and answers keys/me, then "others" removes it; a replay is refused.
import { build } from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import assert from "node:assert/strict";
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign } from "node:crypto";

const out = await build({ entryPoints: [new URL("./worker.js", import.meta.url).pathname], bundle: true, format: "esm", platform: "neutral", write: false, conditions: ["worker", "browser"] });
const mf = new Miniflare(convertV4MiniflareOptions({ modules: true, script: out.outputFiles[0].text, compatibilityDate: "2026-01-01" }));

const APP = "dev.example.app";
const N = BigInt("0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
const device = () => {
  const priv = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey;
  const jwk = createPublicKey(priv).export({ format: "jwk" });
  return { priv, pub: Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]).toString("base64url") };
};
// ECDSA P-256 raw r||s with the low s, as every part signs.
const sig = (d, text) => {
  const b = sign("sha256", Buffer.from(text), { key: d.priv, dsaEncoding: "ieee-p1363" });
  const s = BigInt("0x" + b.subarray(32).toString("hex"));
  return (s > N / 2n ? Buffer.concat([b.subarray(0, 32), Buffer.from((N - s).toString(16).padStart(64, "0"), "hex")]) : b).toString("base64url");
};
const request = (d, route, body) => {
  const text = JSON.stringify(body), t = Date.now(), n = randomBytes(16).toString("base64url");
  const signed = ["lbk1", "req", APP, d.pub, "POST", "/kh/keys/" + route, createHash("sha256").update(text).digest("base64url"), "https://x", t, n].join("\n");
  return { method: "POST", headers: { "login-billing-key": `v1 k=${d.pub} t=${t} n=${n} s=${sig(d, signed)}` }, body: text };
};
const call = async (r, route) => { const res = await mf.dispatchFetch("https://x/kh/keys/" + route, r); return [res.status, await res.json()]; };
const post = (d, route, body = {}) => call(request(d, route, body), route);

try {
  const parent = device(), browser = device();
  const [, started] = await post(parent, "start", { role: "parent" });
  assert.equal(started.role, "parent");
  assert.deepEqual(await post(browser, "me"), [401, { error: "not_signed_in" }]);
  const issued = Date.now();
  const add = { key: browser.pub, role: "child", issued, signer: parent.pub };
  add.s = sig(parent, ["lbk1", "add", APP, add.key, add.role, issued, add.signer].join("\n"));
  const id = randomBytes(16).toString("base64url"), exp = issued + 600000;
  const consent = { id, exp, s: sig(browser, ["lbk1/admit-consent", APP, browser.pub, id, exp].join("/")) }; // 1.59: the browser's own word
  assert.deepEqual(await post(parent, "admit", { add }), [403, { error: "consent_invalid" }]);
  const admit = request(parent, "admit", { add, consent });
  assert.deepEqual(await call(admit, "admit"), [200, { entry: started.entry, role: "child" }]);
  assert.deepEqual(await call(admit, "admit"), [401, { error: "key_replayed" }]);
  assert.deepEqual(await post(parent, "admit", { add, consent }), [409, { error: "add_used" }]);
  assert.deepEqual(await post(browser, "me"), [200, { entry: started.entry, role: "child" }]);
  assert.deepEqual(await post(parent, "others"), [200, { removed: 1 }]);
  assert.deepEqual(await post(browser, "me"), [401, { error: "not_signed_in" }]);
  // the team model (1.64): create, until, invite, qr, join, key, under workerd with WebCrypto only
  const tpost = async (d, route, body, path = "/t/team/" + route) => {
    const text = JSON.stringify(body), t = Date.now(), n = randomBytes(16).toString("base64url");
    const signed = ["lbk1", "req", APP, d.pub, "POST", path, createHash("sha256").update(text).digest("base64url"), "https://x", t, n].join("\n");
    const res = await mf.dispatchFetch("https://x" + path, { method: "POST", headers: { "login-billing-key": `v1 k=${d.pub} t=${t} n=${n} s=${sig(d, signed)}` }, body: text });
    return [res.status, await res.json()];
  };
  const addFor = (R, d, at) => { const a = { key: d.pub, role: "child", issued: at, signer: R.pub }; a.s = sig(R, ["lbk1", "add", APP, a.key, a.role, at, a.signer].join("\n")); return a; };
  const b = (s) => createHash("sha256").update(s).digest("base64url");
  const fields = (name) => ({ nameHash: b(name), kind: "password", v: randomBytes(32).toString("base64url"), kauth: randomBytes(32).toString("base64url"), rblob: randomBytes(60).toString("base64url") });
  const rep = device(), R1 = device();
  const [cs, created] = await tpost(rep, "create", { team: randomBytes(16).toString("base64url"), add: addFor(R1, rep, Date.now()), ...fields("alice") });
  assert.equal(cs, 200); assert.equal(created.role, "representative");
  const until = Date.now() + 31 * 86400000, at = Date.now();
  const [us] = await tpost(rep, "until", { until, issued: at, signer: rep.pub, s: sig(rep, ["lbk1", "until", APP, created.team, until, at, rep.pub].join("\n")) });
  assert.equal(us, 200);
  const [is, inv] = await tpost(rep, "invite", {});
  assert.equal(is, 200);
  const qres = await mf.dispatchFetch("https://x/t/team/qr", { method: "POST", body: JSON.stringify({ team: inv.team, invite: inv.secret }) });
  const q = await qres.json();
  assert.equal(qres.status, 200);
  const joiner = device(), R2 = device();
  const [js, joined] = await tpost(joiner, "join", { team: inv.team, q: q.q, add: addFor(R2, joiner, Date.now()), ...fields("bob") });
  assert.equal(js, 200); assert.equal(joined.role, "member");
  const [ks, keys] = await tpost(joiner, "key", {});
  assert.equal(ks, 200); assert.equal(keys.keys.length, 1);
  console.log("workerd smoke: ok");
} finally {
  await mf.dispose();
}
