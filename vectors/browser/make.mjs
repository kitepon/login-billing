// Makes vectors/browser/cases.json: the lbw1 QR (contract 1.57) every part parses and every scanner accepts or refuses.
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
const app = "dev.example.app";
const link = (frag, a = app) => "https://login-billing.kitepon.dev/join/" + a + "#" + frag;
const ok = (name, qr, extra = {}) => ({ name, qr, ok: true, ...extra });
const no = (name, qr) => ({ name, qr, ok: false });
const offCurve = b64u(Buffer.concat([Buffer.from([4]), randomBytes(64)]));

const cases = [
  ok("google link", link(`lbw1:${id}.${key}.google.${token}`), { id, key, provider: "google", token }),
  ok("apple link", link(`lbw1:${id}.${key}.apple.${token}`), { id, key, provider: "apple", token }),
  ok("app id with dots and dashes", link(`lbw1:${id}.${key}.google.${token}`, "olremotewindow-1.x"), { id, key, provider: "google", token }),
  no("bare text, no join link", `lbw1:${id}.${key}.google.${token}`),
  no("join prefix without a fragment", "https://login-billing.kitepon.dev/join/" + app),
  no("fragment of another form", link("lbxx:" + id)),
  no("id of 15 bytes", link(`lbw1:${b64u(randomBytes(15))}.${key}.google.${token}`)),
  no("id not canonical", link(`lbw1:${id.slice(0, 21)}.${key}.google.${token}`)),
  no("key of 64 bytes", link(`lbw1:${id}.${b64u(randomBytes(64))}.google.${token}`)),
  no("key not on the curve", link(`lbw1:${id}.${offCurve}.google.${token}`)),
  no("provider github", link(`lbw1:${id}.${key}.github.${token}`)),
  no("provider in capitals", link(`lbw1:${id}.${key}.Google.${token}`)),
  no("token of two parts", link(`lbw1:${id}.${key}.google.${token.split(".").slice(0, 2).join(".")}`)),
  no("token of four parts", link(`lbw1:${id}.${key}.google.${token}.x`)),
  no("empty token", link(`lbw1:${id}.${key}.google.`)),
  no("app id with a slash", "https://login-billing.kitepon.dev/join/a/b#" + `lbw1:${id}.${key}.google.${token}`),
  no("another host", `https://example.com/join/${app}#lbw1:${id}.${key}.google.${token}`),
];
writeFileSync(new URL("./cases.json", import.meta.url), JSON.stringify({ nonce: "lbw1|<id>|<key>", cases }, null, 2) + "\n");
console.log(cases.length, "cases");
