// Regenerates vectors/pc-standalone/license.json from a fixed TEST-ONLY Ed25519 seed (never a production key). Run: node pc/tools/gen-vectors.mjs
import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { writeFileSync } from "node:fs";
const seed = Buffer.alloc(32, 7);
const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
const pub = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(12);
const b64u = (b) => Buffer.from(b).toString("base64url");
const mk = (p, over = {}) => {
  const pj = typeof p === "string" ? p : JSON.stringify(p);
  const body = b64u(Buffer.from(pj));
  const sig = over.sig ?? sign(null, Buffer.from("lbp5\n" + body), key);
  return "lbp5." + (over.body ?? body) + "." + b64u(sig);
};
const ok = { v: 1, app: "dev.kitepon.testapp", ed: "standard", kid: "k1", id: "opaque-0001", iat: 1790000000 };
const good = mk(ok);
const [h, pl, sg] = good.split(".");
const flip = Buffer.from(sg, "base64url"); flip[0] ^= 1;
const cases = [
  { name: "valid", token: good, app_id: "dev.kitepon.testapp", expect: 0 },
  { name: "tampered signature", token: mk(ok, { sig: flip }), app_id: "dev.kitepon.testapp", expect: 22 },
  { name: "tampered payload", token: "lbp5." + b64u(Buffer.from(JSON.stringify({ ...ok, id: "opaque-0002" }))) + "." + sg, app_id: "dev.kitepon.testapp", expect: 22 },
  { name: "wrong app", token: good, app_id: "dev.kitepon.other", expect: 22 },
  { name: "unknown kid", token: mk({ ...ok, kid: "k9" }), app_id: "dev.kitepon.testapp", expect: 22 },
  { name: "version 2", token: mk({ ...ok, v: 2 }), app_id: "dev.kitepon.testapp", expect: 22 },
  { name: "padded base64url payload", token: "lbp5." + pl + "=." + sg, app_id: "dev.kitepon.testapp", expect: 22 },
  { name: "standard base64 alphabet", token: "lbp5." + pl.replace(/-/g, "+").replace(/_/g, "/") + "." + sg, app_id: "dev.kitepon.testapp", expect: pl.includes("-") || pl.includes("_") ? 22 : 0 },
  { name: "malformed json", token: mk("{not json"), app_id: "dev.kitepon.testapp", expect: 22 },
  { name: "nested json", token: mk('{"v":1,"app":"dev.kitepon.testapp","kid":"k1","x":{"a":1}}'), app_id: "dev.kitepon.testapp", expect: 22 },
  { name: "duplicate member", token: mk('{"v":1,"v":1,"app":"dev.kitepon.testapp","kid":"k1"}'), app_id: "dev.kitepon.testapp", expect: 22 },
  { name: "wrong prefix", token: good.replace("lbp5.", "lbp4."), app_id: "dev.kitepon.testapp", expect: 22 },
  { name: "four parts", token: good + ".x", app_id: "dev.kitepon.testapp", expect: 22 },
  { name: "empty", token: "", app_id: "dev.kitepon.testapp", expect: 22 },
];
writeFileSync(new URL("../../vectors/pc-standalone/license.json", import.meta.url), JSON.stringify({
  note: "TEST-ONLY key (seed = 32 bytes of 0x07). expect is lb_pc_status_t: 0 ok, 22 license_invalid. Signature is over UTF-8('lbp5\\n' + b64u(payload_json)).",
  keys: [{ kid: "k1", pub_hex: Buffer.from(pub).toString("hex") }],
  cases,
}, null, 2) + "\n");
