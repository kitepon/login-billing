// Makes vectors/browser/cases.json: the lbw1 QR (contract 1.57, 1.59: with the browser's consent exp and s) every part parses and every scanner accepts or refuses.
// Run: node vectors/browser/make.mjs. The outputs are committed; a new run makes new keys.
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";

const b64u = (b) => Buffer.from(b).toString("base64url");
const point = () => {
  const jwk = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "jwk" });
  return Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]);
};
const key = b64u(point());
const id = b64u(randomBytes(16));
const jwt = (n) => [b64u(Buffer.from(JSON.stringify({ alg: "RS256", kid: "k1", typ: "JWT" }))), b64u(randomBytes(n)), b64u(randomBytes(256))].join(".");
const token = jwt(600);
const exp = "1795000600000";
const sg = b64u(randomBytes(64)); // the consent's signature: only its shape is read by a parser (the server verifies it)
const app = "dev.example.app";
const link = (frag, a = app) => "https://login-billing.kitepon.dev/join/" + a + "#" + frag;
const ok = (name, qr, extra = {}) => ({ name, qr, ok: true, ...extra });
const no = (name, qr) => ({ name, qr, ok: false });
const offCurve = b64u(Buffer.concat([Buffer.from([4]), randomBytes(64)]));

const L = (idv, k, prov, e, s, t) => `lbw1:${idv}.${k}.${prov}.${e}.${s}.${t}`;
const cases = [
  ok("google link", link(L(id, key, "google", exp, sg, token)), { id, key, provider: "google", exp, s: sg, token }),
  ok("apple link", link(L(id, key, "apple", exp, sg, token)), { id, key, provider: "apple", exp, s: sg, token }),
  ok("app id with dots and dashes", link(L(id, key, "google", exp, sg, token), "olremotewindow-1.x"), { id, key, provider: "google", exp, s: sg, token }),
  ok("exp of one digit", link(L(id, key, "google", "1", sg, token)), { id, key, provider: "google", exp: "1", s: sg, token }),
  no("the QR of 0.24.0, no consent", link(`lbw1:${id}.${key}.google.${token}`)),
  no("bare text, no join link", L(id, key, "google", exp, sg, token)),
  no("join prefix without a fragment", "https://login-billing.kitepon.dev/join/" + app),
  no("fragment of another form", link("lbxx:" + id)),
  no("id of 15 bytes", link(L(b64u(randomBytes(15)), key, "google", exp, sg, token))),
  no("id not canonical", link(L(id.slice(0, 21), key, "google", exp, sg, token))),
  no("key of 64 bytes", link(L(id, b64u(randomBytes(64)), "google", exp, sg, token))),
  no("key not on the curve", link(L(id, offCurve, "google", exp, sg, token))),
  no("provider github", link(L(id, key, "github", exp, sg, token))),
  no("provider in capitals", link(L(id, key, "Google", exp, sg, token))),
  no("exp empty", link(L(id, key, "google", "", sg, token))),
  no("exp with a leading zero", link(L(id, key, "google", "0123", sg, token))),
  no("exp zero", link(L(id, key, "google", "0", sg, token))),
  no("exp of 16 digits", link(L(id, key, "google", "1795000600000000", sg, token))),
  no("exp negative", link(L(id, key, "google", "-5", sg, token))),
  no("exp with a decimal point", link(L(id, key, "google", "17950006.5", sg, token))),
  no("consent of 63 bytes", link(L(id, key, "google", exp, b64u(randomBytes(63)), token))),
  no("consent of 65 bytes", link(L(id, key, "google", exp, b64u(randomBytes(65)), token))),
  no("consent not canonical", link(L(id, key, "google", exp, sg.slice(0, 85) + "B", token))),
  no("consent empty", link(L(id, key, "google", exp, "", token))),
  no("token of two parts", link(L(id, key, "google", exp, sg, token.split(".").slice(0, 2).join(".")))),
  no("token of four parts", link(L(id, key, "google", exp, sg, token + ".x"))),
  no("empty token", link(L(id, key, "google", exp, sg, ""))),
  no("app id with a slash", "https://login-billing.kitepon.dev/join/a/b#" + L(id, key, "google", exp, sg, token)),
  no("another host", `https://example.com/join/${app}#` + L(id, key, "google", exp, sg, token)),
];
writeFileSync(new URL("./cases.json", import.meta.url), JSON.stringify({ nonce: "lbw1|<id>|<key>", cases }, null, 2) + "\n");
console.log(cases.length, "cases");
