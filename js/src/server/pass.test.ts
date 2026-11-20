import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PassCodec, newPassId, passIdBelongsTo } from "./pass.js";
import { fromB64u } from "./crypto.js";
import { LoginBillingError } from "./errors.js";

const v = JSON.parse(readFileSync(new URL("../../../vectors/pass.json", import.meta.url), "utf8"));
const kv = JSON.parse(readFileSync(new URL("../../../vectors/k.json", import.meta.url), "utf8"));

test("pass seals to the fixed vector and opens back", async () => {
  const codec = new PassCodec({ current: { id: v.keyId, key: v.passKeyBase64url } });
  assert.equal(await codec.seal(v.body, fromB64u(v.ivBase64url)), v.pass);
  assert.deepEqual(await codec.open(v.pass), v.body);
});

test("rotation: a pass sealed with the previous key still opens; an unknown key does not", async () => {
  const old = new PassCodec({ current: { id: "k1", key: v.passKeyBase64url } });
  const token = await old.seal(v.body);
  const rotated = new PassCodec({ current: { id: "k2", key: new Uint8Array(32).fill(5) }, previous: { id: "k1", key: v.passKeyBase64url } });
  assert.deepEqual(await rotated.open(token), v.body);
  const fresh = new PassCodec({ current: { id: "k2", key: new Uint8Array(32).fill(5) } });
  await assert.rejects(fresh.open(token), (e: unknown) => e instanceof LoginBillingError && e.code === "pass_invalid");
});

test("tampered or malformed passes are pass_invalid", async () => {
  const codec = new PassCodec({ current: { id: v.keyId, key: v.passKeyBase64url } });
  const bad = v.pass.slice(0, -2) + (v.pass.endsWith("A") ? "BB" : "AA");
  for (const t of [bad, "v2." + v.pass.slice(3), "", "v1.k1", "v1.k1.@@@", v.pass + ".x"]) {
    await assert.rejects(codec.open(t), (e: unknown) => e instanceof LoginBillingError && e.code === "pass_invalid");
  }
});

test("pass id carries an HMAC tag over K (fixed vector)", async () => {
  const kKey = fromB64u(kv.kKeyBase64url);
  const p = v.passId;
  assert.equal(await newPassId(kKey, p.k, fromB64u(p.randomBase64url)), p.pid);
  assert.ok(await passIdBelongsTo(kKey, p.k, p.pid));
  assert.ok(!(await passIdBelongsTo(kKey, kv.cases[1].k, p.pid)));
  assert.ok(!(await passIdBelongsTo(kKey, p.k, "short")));
});
