// Makes vectors/keyholes/cases.json (contract 1.47, docs/keyholes.md): exact signed texts, valid and tampered signatures. Every part checks every case.
// Run: node vectors/keyholes/make.mjs. Keys are fixed (from fixed scalars); ECDSA signatures are random, so each run writes new signatures that verify the same.
import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { writeFileSync } from "node:fs";

const b64u = (b) => Buffer.from(b).toString("base64url");
const sha = (b) => createHash("sha256").update(b).digest();
// A fixed P-256 key from a scalar d (32 bytes): node derives the point.
function keyFrom(dHex) {
  const d = Buffer.from(dHex, "hex");
  const pkcs8 = Buffer.concat([Buffer.from("3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420", "hex"), d]);
  const priv = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const jwk = createPublicKey(priv).export({ format: "jwk" });
  const pub = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]);
  return { priv, d: b64u(d), pub: b64u(pub) };
}
const sig = (k, text) => b64u(sign("sha256", Buffer.from(text, "utf8"), { key: k.priv, dsaEncoding: "ieee-p1363" }));
const ok = (pubB64u, text, s) => {
  const p = Buffer.from(pubB64u, "base64url");
  const key = createPublicKey({ key: { kty: "EC", crv: "P-256", x: b64u(p.subarray(1, 33)), y: b64u(p.subarray(33)) }, format: "jwk" });
  return verify("sha256", Buffer.from(text, "utf8"), { key, dsaEncoding: "ieee-p1363" }, Buffer.from(s, "base64url"));
};
const flip = (s) => { const b = Buffer.from(s, "base64url"); b[10] ^= 1; return b64u(b); };

const appId = "dev.example.app";
const parent = keyFrom("1".repeat(64)), child = keyFrom("2".repeat(64)), stranger = keyFrom("3".repeat(64));
const reqText = (r) => ["lbk1", "req", appId, r.k, r.method.toUpperCase(), r.path, b64u(sha(Buffer.from(r.body, "utf8"))), r.origin, String(r.t), r.n].join("\n");
const addText = (a) => ["lbk1", "add", appId, a.key, a.role, String(a.issued), a.signer].join("\n");

const T = 1795000000000;
const requests = [
  { name: "a POST with a JSON body", k: child.pub, method: "POST", path: "/api/v1/items?x=1&y=%20z", body: "{\"a\":1}", origin: "https://api.example.com", t: T, n: "AAECAwQFBgcICQoLDA0ODw" },
  { name: "a GET with no body (the hash of the empty string)", k: parent.pub, method: "get", path: "/api/v1/ws", body: "", origin: "https://api.example.com:8443", t: T + 1, n: "EBESExQVFhcYGRobHB0eHw" },
].map((r) => {
  const text = reqText(r);
  const s = sig(r.k === child.pub ? child : parent, text);
  return { ...r, text, header: `v1 k=${r.k} t=${r.t} n=${r.n} s=${s}`, s, tampered: { s: flip(s), otherPath: reqText({ ...r, path: r.path + "x" }), otherOrigin: reqText({ ...r, origin: "https://evil.example" }) } };
});
const adds = [
  { name: "a parent adds a child", key: child.pub, role: "child", issued: T, signer: parent.pub },
  { name: "a parent adds another parent", key: stranger.pub, role: "parent", issued: T + 5, signer: parent.pub },
].map((a) => { const text = addText(a); return { ...a, text, s: sig(parent, text), tampered: { s: flip(sig(parent, text)), byChild: sig(child, text) } }; });

for (const r of requests) if (!ok(r.k, r.text, r.s) || ok(r.k, r.text, r.tampered.s)) throw new Error("self-check " + r.name);
for (const a of adds) if (!ok(a.signer, a.text, a.s) || ok(a.signer, a.text, a.tampered.byChild)) throw new Error("self-check " + a.name);

writeFileSync(new URL("cases.json", import.meta.url), JSON.stringify({
  note: "docs/keyholes.md. Keys: d is the private scalar (b64u, tests only), pub the 65-byte point. Each part: rebuild `text` from the fields byte for byte, verify `s` under the key, refuse every `tampered` signature, and verify its own fresh signature of `text` with node's or its own verifier.",
  appId, keys: { parent, child, stranger }.constructor && { parent: { d: parent.d, pub: parent.pub }, child: { d: child.d, pub: child.pub }, stranger: { d: stranger.d, pub: stranger.pub } },
  requests, adds,
}, null, 2) + "\n");
console.log("written");
