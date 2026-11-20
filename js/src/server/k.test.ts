import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { deriveKWith, isK } from "./k.js";
import { fromB64u } from "./crypto.js";

const vectors = JSON.parse(readFileSync(new URL("../../../vectors/k.json", import.meta.url), "utf8"));

test("K matches the fixed vectors (computed independently with node:crypto)", async () => {
  const kKey = fromB64u(vectors.kKeyBase64url);
  for (const c of vectors.cases) {
    const k = await deriveKWith(kKey, c.provider, c.subject);
    assert.equal(k, c.k);
    assert.ok(isK(k));
  }
});

test("K differs per provider and per key", async () => {
  const a = await deriveKWith(new Uint8Array(32).fill(1), "apple", "x");
  assert.notEqual(a, await deriveKWith(new Uint8Array(32).fill(1), "google", "x"));
  assert.notEqual(a, await deriveKWith(new Uint8Array(32).fill(2), "apple", "x"));
});
