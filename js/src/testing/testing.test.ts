import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { createTestKit } from "./index.js";
import { createLoginBilling, MemoryStorage } from "../server/index.js";

test("testing entry: a product test signs in and attaches purchases on the real server paths", async () => {
  const kit = await createTestKit();
  const lb = createLoginBilling({
    signIn: { apple: ["dev.example.app"], google: ["web-client"] },
    stores: { apple: kit.appleStore("dev.example.app"), google: kit.googleStore("dev.example.app") },
    products: [{ productId: "monthly", store: "apple", kind: "subscription" }, { productId: "monthly", store: "google", kind: "subscription" }],
    kKey: new Uint8Array(32).fill(1),
    passKeys: { current: { id: "k1", key: new Uint8Array(32).fill(2) } },
    storage: new MemoryStorage(),
    fetch: kit.fetch,
  });
  kit.apple.transactions["100"] = { transactionId: "100", originalTransactionId: "100", productId: "monthly", bundleId: "dev.example.app", expiresDate: Date.now() + 86400_000 };
  const a = await lb.signInNonce();
  const r = await lb.signIn({ provider: "apple", idToken: await kit.appleIdToken({ aud: "dev.example.app", sub: "user-1", nonce: a.nonce }), nonce: a.nonce, receipts: [{ store: "apple", transactionId: "100" }] });
  assert.deepEqual(r.receiptResults, [{ result: "attached" }]);
  assert.equal(r.entitlements[0]?.productId, "monthly");
  kit.google.subscriptions["tok"] = { subscriptionState: "SUBSCRIPTION_STATE_ACTIVE", acknowledgementState: "ACKNOWLEDGEMENT_STATE_PENDING", lineItems: [{ productId: "monthly", expiryTime: new Date(Date.now() + 86400_000).toISOString() }] };
  const g = await lb.signInNonce();
  const s = await lb.signIn({ provider: "google", idToken: await kit.googleIdToken({ aud: "web-client.apps.googleusercontent.com", sub: "user-2", nonce: g.nonce }), nonce: g.nonce, receipts: [{ store: "google", productId: "monthly", purchaseToken: "tok" }] });
  assert.deepEqual(s.receiptResults, [{ result: "attached" }]);
  assert.equal(kit.google.subscriptions["tok"]!.acknowledgementState, "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED");
  kit.down = true;
  const d = await lb.signInNonce();
  const t = await lb.signIn({ provider: "apple", idToken: await kit.appleIdToken({ aud: "dev.example.app", sub: "user-1", nonce: d.nonce }), nonce: d.nonce, receipts: [{ store: "apple", transactionId: "100" }] });
  assert.deepEqual(t.receiptResults, [{ result: "store_unreachable" }]);
  kit.reset();
  assert.deepEqual([kit.calls.length, Object.keys(kit.apple.transactions).length, kit.down], [0, 0, false]);
});

test("the server and web entries never load the testing entry", () => {
  const dist = new URL("../", import.meta.url);
  const walk = (d: URL): string[] => readdirSync(d, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? walk(new URL(e.name + "/", d)) : e.name.endsWith(".js") && !e.name.endsWith(".test.js") ? [new URL(e.name, d).pathname] : []);
  for (const part of ["server/", "web/"]) for (const f of walk(new URL(part, dist))) assert.ok(!/testing\//.test(readFileSync(f, "utf8")), f);
});
