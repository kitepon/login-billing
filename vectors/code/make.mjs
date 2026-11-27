// Makes vectors/code/cases.json: the join code (lbc1) and the return link (lbr1) of contract 1.60, which every part parses and every scanner accepts or refuses,
// and one sealed return (a fixed nonce) that every part opens under the one-time key. Run: node vectors/code/make.mjs. The outputs are committed; a new run makes new keys.
import { createCipheriv, generateKeyPairSync, randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";

const b64u = (b) => Buffer.from(b).toString("base64url");
const point = () => {
  const jwk = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "jwk" });
  return Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]);
};
const jwt = (n) => [b64u(JSON.stringify({ alg: "RS256", kid: "k1", typ: "JWT" })), b64u(randomBytes(n)), b64u(randomBytes(256))].join(".");
const JOIN = "https://login-billing.kitepon.dev/join/";
const parent = "dev.example.parent", wanting = "dev.example.wanting";
const id = b64u(randomBytes(16)), key = b64u(randomBytes(16)), token = jwt(500), dk = b64u(point());
const link = (frag, a = parent) => JOIN + a + "#" + frag;
const code = (o) => "lbc1:" + b64u(JSON.stringify(o));
const base = { v: 1, id, k: key, a: ["192.168.1.20", "fd12:3456:789a::5"], p: 47123, t: token };
const ok = (name, qr, f) => ({ name, qr, ok: true, ...f });
const no = (name, qr) => ({ name, qr, ok: false });
const f = (o) => ({ id: o.id, k: o.k, a: o.a, p: o.p, t: o.t, dk: o.dk ?? null, r: o.r ?? null, w: o.w ?? null });

const codes = [
  ok("code with the hello's token only", link(code({ ...base })), f(base)),
  ok("code with device key, role and the wanting app id", link(code({ ...base, dk, r: "child", w: wanting })), f({ ...base, dk, r: "child", w: wanting })),
  ok("code with the parent role", link(code({ ...base, dk, r: "parent", w: wanting })), f({ ...base, dk, r: "parent", w: wanting })),
  ok("app id with dots and dashes", link(code({ ...base, w: wanting }), "olremotewindow-1.x"), f({ ...base, w: wanting })),
  ok("one address, the highest port", link(code({ ...base, a: ["10.0.0.5"], p: 65535 })), f({ ...base, a: ["10.0.0.5"], p: 65535 })),
  no("bare text, no join link", code({ ...base })),
  no("another host", JOIN.replace("login-billing.kitepon.dev", "example.com") + parent + "#" + code({ ...base })),
  no("app id with a slash", JOIN + "a/b#" + code({ ...base })),
  no("no fragment", JOIN + parent),
  no("fragment of another form", link("lbxx:" + b64u("{}"))),
  no("not base64url", link("lbc1:@@@@")),
  no("not JSON", link("lbc1:" + b64u("no"))),
  no("v 2", link(code({ ...base, v: 2 }))),
  no("id of 15 bytes", link(code({ ...base, id: b64u(randomBytes(15)) }))),
  no("id not canonical", link(code({ ...base, id: id.slice(0, 21) + "B" }))),
  no("key of 17 bytes", link(code({ ...base, k: b64u(randomBytes(17)) }))),
  no("no addresses", link(code({ ...base, a: [] }))),
  no("five addresses", link(code({ ...base, a: ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"] }))),
  no("a public address", link(code({ ...base, a: ["8.8.8.8"] }))),
  no("a host name", link(code({ ...base, a: ["printer.local"] }))),
  no("port 0", link(code({ ...base, p: 0 }))),
  no("port 65536", link(code({ ...base, p: 65536 }))),
  no("no token", link(code({ ...base, t: undefined }))),
  no("token of two parts", link(code({ ...base, t: token.split(".").slice(0, 2).join(".") }))),
  no("empty token part", link(code({ ...base, t: "a..c" }))),
  no("device key without a role", link(code({ ...base, dk }))),
  no("role without a device key", link(code({ ...base, r: "child" }))),
  no("role of another word", link(code({ ...base, dk, r: "admin" }))),
  no("device key of 64 bytes", link(code({ ...base, dk: b64u(randomBytes(64)), r: "child" }))),
  no("device key not on the curve", link(code({ ...base, dk: b64u(Buffer.concat([Buffer.from([4]), randomBytes(64)])), r: "child" }))),
  no("wanting app id with a slash", link(code({ ...base, w: "a/b" }))),
  no("wanting app id of 129 characters", link(code({ ...base, w: "a".repeat(129) }))),
];

// A sealed return with a fixed nonce: AES-128-GCM under `key`, AAD "lbl2|<id>|reply", plain = the reply JSON.
const reply = JSON.stringify({ v: 1, id, s: "none", pt: jwt(300) });
const nonce = Buffer.alloc(12, 7);
const c = createCipheriv("aes-128-gcm", Buffer.from(key, "base64url"), nonce);
c.setAAD(Buffer.from("lbl2|" + id + "|reply"));
const sealed = b64u(Buffer.concat([nonce, c.update(reply, "utf8"), c.final(), c.getAuthTag()]));
const ret = (frag, a = wanting) => link(frag, a);
const returns = [
  ok("return link", ret("lbr1:" + id + "." + sealed), { id, sealed }),
  ok("return link, app id with dots and dashes", ret("lbr1:" + id + "." + sealed, "olremotewindow-1.x"), { id, sealed }),
  no("bare text, no join link", "lbr1:" + id + "." + sealed),
  no("another host", JOIN.replace("login-billing.kitepon.dev", "example.com") + wanting + "#lbr1:" + id + "." + sealed),
  no("app id with a slash", JOIN + "a/b#lbr1:" + id + "." + sealed),
  no("no fragment", JOIN + wanting),
  no("id of 15 bytes", ret("lbr1:" + b64u(randomBytes(15)) + "." + sealed)),
  no("id not canonical", ret("lbr1:" + id.slice(0, 21) + "B." + sealed)),
  no("no sealed part", ret("lbr1:" + id)),
  no("empty sealed part", ret("lbr1:" + id + ".")),
  no("sealed part shorter than a nonce and a tag", ret("lbr1:" + id + "." + b64u(randomBytes(27)))),
  no("sealed part over 16 KiB", ret("lbr1:" + id + "." + b64u(randomBytes(16 * 1024 + 1)))),
  no("sealed part not canonical", ret("lbr1:" + id + "." + b64u(randomBytes(31)).slice(0, -1) + "B")),
  no("sealed part with a dot", ret("lbr1:" + id + "." + sealed + ".x")),
  no("a join code is not a return", link(code({ ...base }))),
];
// The same text is the reply of the same id under the same key; any other id, key or direction does not open it.
writeFileSync(new URL("./cases.json", import.meta.url), JSON.stringify({ parentAppId: parent, wantingAppId: wanting, codes, returns, sealed: { id, key, sealed, plain: reply, aad: "lbl2|" + id + "|reply" } }, null, 2) + "\n");
console.log(codes.length, "codes,", returns.length, "returns");
