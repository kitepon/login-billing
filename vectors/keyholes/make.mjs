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
// 1.48 K3: every signature is low-s (s <= n/2); a verifier refuses the high-s twin (r, n - s).
const N = BigInt("0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
const sOf = (b) => BigInt("0x" + Buffer.from(b).subarray(32).toString("hex"));
const withS = (b, s) => Buffer.concat([Buffer.from(b).subarray(0, 32), Buffer.from(s.toString(16).padStart(64, "0"), "hex")]);
const low = (b) => (sOf(b) > N / 2n ? withS(b, N - sOf(b)) : Buffer.from(b));
const twin = (s) => b64u(withS(Buffer.from(s, "base64url"), N - sOf(Buffer.from(s, "base64url"))));
const sig = (k, text) => b64u(low(sign("sha256", Buffer.from(text, "utf8"), { key: k.priv, dsaEncoding: "ieee-p1363" })));
// 1.48: base64url must be canonical; the last character of an 86- or 87-character text has spare bits, and setting one gives another text of the same bytes.
const B64U = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const spare = (x) => x.slice(0, -1) + B64U[B64U.indexOf(x.at(-1)) | 1];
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

// 1.48: cases every part refuses (a verifier answers false; the server answers key_invalid for a request, add_invalid for an add).
const r0 = requests[0], a0 = adds[0];
const kAlias = spare(r0.k), signerAlias = spare(a0.signer);
const kAliasText = reqText({ ...r0, k: kAlias }), signerAliasText = addText({ ...a0, signer: signerAlias });
const refused = [
  { name: "a request's high-s twin", kind: "req", key: r0.k, text: r0.text, s: twin(r0.s) },
  { name: "a request signature with a spare bit set", kind: "req", key: r0.k, text: r0.text, s: spare(r0.s) },
  { name: "a request key with a spare bit set (the text names that spelling)", kind: "req", key: kAlias, text: kAliasText, s: sig(child, kAliasText) },
  { name: "an add's high-s twin", kind: "add", key: a0.signer, text: a0.text, s: twin(a0.s) },
  { name: "an add signature with a spare bit set", kind: "add", key: a0.signer, text: a0.text, s: spare(a0.s) },
  { name: "an add signer with a spare bit set (the text names that spelling)", kind: "add", key: signerAlias, text: signerAliasText, s: sig(parent, signerAliasText) },
];
// Each refused case verifies under node (which ignores spare bits and takes high s), so a part's refusal is its own canonical and low-s rule.
for (const c of refused) if (!ok(c.key, c.text, c.s)) throw new Error("self-check: lenient verify " + c.name);
if (kAlias === r0.k || signerAlias === a0.signer || spare(r0.s) === r0.s) throw new Error("self-check: spare bit already set");
for (const r of [...requests, ...adds]) if (sOf(Buffer.from(r.s, "base64url")) > N / 2n) throw new Error("self-check: high s " + r.name);

// 1.48 K2: the QR's h covers the hello's token, and its key and role when it carries them.
const tok = "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3QifQ.eyJzdWIiOiIxMjMifQ.c2ln";
const helloHash = [
  { name: "a hello with no key: the token alone", t: tok, h: b64u(sha(tok)) },
  { name: "a child's hello: token | k | r", t: tok, k: child.pub, r: "child", h: b64u(sha(`${tok}|${child.pub}|child`)) },
  { name: "a parent's hello: token | k | r", t: tok, k: parent.pub, r: "parent", h: b64u(sha(`${tok}|${parent.pub}|parent`)) },
];
// 1.48 K1: the phone's token in a reply that carries an add names the request and the add's signer.
const nonce = (prefix, id) => b64u(sha(`${prefix}|${id}`));
const ID = "AAECAwQFBgcICQoLDA0ODw";
const addNonce = [
  { name: "the parent signs", id: ID, signer: parent.pub, nonce: nonce("lbp2", `${ID}|${b64u(sha(Buffer.from(parent.pub, "base64url")))}`), plain: nonce("lbp2", ID) },
  { name: "another signer gives another nonce", id: ID, signer: stranger.pub, nonce: nonce("lbp2", `${ID}|${b64u(sha(Buffer.from(stranger.pub, "base64url")))}`), plain: nonce("lbp2", ID) },
];
if (addNonce[0].nonce === addNonce[1].nonce || addNonce[0].nonce === addNonce[0].plain) throw new Error("self-check addNonce");

for (const r of requests) if (!ok(r.k, r.text, r.s) || ok(r.k, r.text, r.tampered.s)) throw new Error("self-check " + r.name);
for (const a of adds) if (!ok(a.signer, a.text, a.s) || ok(a.signer, a.text, a.tampered.byChild)) throw new Error("self-check " + a.name);

writeFileSync(new URL("cases.json", import.meta.url), JSON.stringify({
  note: "docs/keyholes.md. Keys: d is the private scalar (b64u, tests only), pub the 65-byte point. Each part: rebuild `text` from the fields byte for byte, verify `s` under the key, refuse every `tampered` signature, and verify its own fresh signature of `text` with node's or its own verifier.",
  appId, keys: { parent, child, stranger }.constructor && { parent: { d: parent.d, pub: parent.pub }, child: { d: child.d, pub: child.pub }, stranger: { d: stranger.d, pub: stranger.pub } },
  requests, adds,
  refused, refusedNote: "1.48: each part's verifier refuses every case (key = the public key the text names, kind req or add); the server answers key_invalid (req) or add_invalid (add). Each verifies under a lenient verifier (node), so the refusal is the part's own canonical and low-s rule.",
  helloHash, helloHashNote: "1.48 K2: QR h = b64u(SHA-256(UTF-8 t)) for a hello with no k; b64u(SHA-256(UTF-8 (t + \"|\" + k + \"|\" + r))) for one with k and r.",
  addNonce, addNonceNote: "1.48 K1: a reply that carries an add carries pt with nonce = b64u(SHA-256(UTF-8 (\"lbp2|\" + id + \"|\" + b64u(SHA-256(the signer's 65 bytes))))); a reply with no add keeps plain = b64u(SHA-256(UTF-8 (\"lbp2|\" + id))).",
}, null, 2) + "\n");
console.log("written");
