import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { AppleStore } from "./apple.js";
import { GoogleStore } from "./google.js";
import { appleJws, ecPem, fakeFetch, json } from "../../testing/fixtures.js";

const load = (n: string) => JSON.parse(readFileSync(new URL("../../../../vectors/stores/" + n, import.meta.url), "utf8"));
const strip = (a: Record<string, unknown>) => Object.fromEntries(Object.entries(a).filter(([, v]) => v !== undefined));

test("App Store answer shapes map to alive / expiry / mark", async () => {
  const v = load("apple.json");
  const now = Date.parse(v.now);
  const key = await ecPem();
  for (const c of v.subscriptionStatuses) {
    const f = fakeFetch([(u) => u.pathname.startsWith("/inApps/v1/subscriptions/") ? json({ data: [{ lastTransactions: [{ originalTransactionId: c.transaction.originalTransactionId, status: c.status, signedTransactionInfo: appleJws(c.transaction), signedRenewalInfo: appleJws(c.renewal) }] }] }) : undefined]);
    const store = new AppleStore({ bundleId: "dev.example.app", issuerId: "i", keyId: "K", privateKey: key }, f.fetch, () => now);
    const a = await store.ask({ store: "apple", kind: "subscription", id: c.transaction.originalTransactionId, productId: "monthly" });
    assert.deepEqual(strip({ alive: a.alive, expiresAt: a.expiresAt, mark: a.mark }), c.expect, "status " + c.status);
  }
  for (const c of v.oneTime) {
    const f = fakeFetch([(u) => u.pathname.startsWith("/inApps/v1/transactions/") ? json({ signedTransactionInfo: appleJws(c.transaction) }) : undefined]);
    const store = new AppleStore({ bundleId: "dev.example.app", issuerId: "i", keyId: "K", privateKey: key }, f.fetch, () => now);
    const a = await store.ask({ store: "apple", kind: "one_time", id: c.transaction.originalTransactionId, productId: "unlock" });
    assert.deepEqual(strip({ alive: a.alive, mark: a.mark }), c.expect);
  }
});

test("App Store API is called with an ES256 bearer for the bundle", async () => {
  const f = fakeFetch([(u) => json({ data: [] })]);
  let auth = "";
  const spy = (async (i: RequestInfo | URL, init?: RequestInit) => { auth = String((init?.headers as Record<string, string>).authorization); return f.fetch(i, init); }) as typeof fetch;
  await new AppleStore({ bundleId: "dev.example.app", issuerId: "iss-1", keyId: "KEY1", privateKey: await ecPem() }, spy, Date.now).ask({ store: "apple", kind: "subscription", id: "1", productId: "m" });
  const [h, c, s] = auth.slice(7).split(".");
  assert.deepEqual(JSON.parse(atob(h!)), { alg: "ES256", kid: "KEY1", typ: "JWT" });
  const claims = JSON.parse(atob(c!.replace(/-/g, "+").replace(/_/g, "/")));
  assert.deepEqual([claims.iss, claims.aud, claims.bid], ["iss-1", "appstoreconnect-v1", "dev.example.app"]);
  assert.equal(s!.length, 86, "P-256 r||s");
});

test("Google Play answer shapes map to alive / expiry / mark", () => {
  const v = load("google.json");
  const now = Date.parse(v.now);
  for (const c of v.subscriptions) {
    const a = GoogleStore.subscriptionAnswer(c.productId, c.answer, now);
    assert.deepEqual(strip({ alive: a.alive, expiresAt: c.expect.expiresAt ? a.expiresAt : undefined, mark: c.expect.mark ? a.mark : undefined }), c.expect, c.answer.subscriptionState + " " + c.productId);
  }
  for (const c of v.products) {
    const a = GoogleStore.productAnswer("unlock", c.answer);
    assert.deepEqual(strip({ alive: a.alive, mark: a.mark }), c.expect);
  }
});
