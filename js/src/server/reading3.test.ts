// Contract 1.20 ("every device signs in"): the section 6 tests of the server part.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createLoginBilling, MemoryStorage, LoginBillingError, type LoginBillingConfig } from "./index.js";
import { SUB, EMAIL } from "../testing/fixtures.js";
import { createTestKit } from "../testing/index.js";

const KKEY = new Uint8Array(32).fill(7);
const PASSKEY = new Uint8Array(32).fill(9);
const BUNDLE = "dev.example.app";
const GCLIENT = "123-web.apps.googleusercontent.com";

let clock = Date.parse("2026-11-20T00:00:00Z");
const now = () => clock;
const nowS = () => Math.floor(clock / 1000);
const kit = await createTestKit({ now });

let storage: MemoryStorage;
beforeEach(() => { storage = new MemoryStorage(now); clock = Date.parse("2026-11-20T00:00:00Z"); kit.reset(); });

function make(extra: Partial<LoginBillingConfig> = {}) {
  return createLoginBilling({
    signIn: { apple: [BUNDLE], google: [GCLIENT] },
    stores: { apple: kit.appleStore(BUNDLE), google: kit.googleStore("dev.example.app") },
    products: [{ productId: "monthly", store: "apple", kind: "subscription" }],
    kKey: KKEY,
    passKeys: { current: { id: "k1", key: PASSKEY } },
    storage,
    fetch: kit.fetch,
    now,
    ...extra,
  });
}
type LB = ReturnType<typeof make>;

const code = (c: string) => (e: unknown) => e instanceof LoginBillingError && e.code === c;
const sha = async (s: string) => Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))).toString("hex");
const appleToken = (claims: Record<string, unknown> = {}) => kit.signIdToken({ iss: "https://appleid.apple.com", aud: BUNDLE, sub: SUB, exp: nowS() + 600, iat: nowS(), email: EMAIL, ...claims });

/** A paid iPhone: Apple sign-in with a live monthly subscription. */
async function paidPhone(lb: LB, sub = SUB) {
  kit.apple.transactions["1001"] = { transactionId: "1001", originalTransactionId: "1001", productId: "monthly", bundleId: BUNDLE, appAccountToken: await lb.deriveK("apple", sub), type: "Auto-Renewable Subscription", expiresDate: clock + 30 * 86_400_000 };
  kit.apple.status["1001"] = 1;
  const { nonce } = await lb.signInNonce();
  return lb.signIn({ provider: "apple", idToken: await appleToken({ nonce: await sha(nonce), sub }), nonce, receipts: [{ store: "apple", transactionId: "1001" }] });
}

/** Two requests at once; returns how many passed. */
async function race<T>(a: () => Promise<T>, b: () => Promise<T>) {
  const r = await Promise.allSettled([a(), b()]);
  return r.filter((x) => x.status === "fulfilled").length;
}

test("1.20 one use: of two parallel sign-ins with one nonce exactly one passes (0.7.2 finding: get then delete let both through)", async () => {
  const lb = make();
  const { nonce } = await lb.signInNonce();
  const idToken = await appleToken({ nonce: await sha(nonce) });
  assert.equal(await race(() => lb.signIn({ provider: "apple", idToken, nonce }), () => lb.signIn({ provider: "apple", idToken, nonce })), 1);
});

test("1.20 one use: of two parallel takes of a ready slot exactly one gets the pass", async () => {
  const lb = make();
  const phone = await paidPhone(lb);
  const s = await lb.handoffStart({ deviceLabel: "PC" });
  await lb.handoffApprove(phone.pass, { slotId: s.slotId });
  await lb.handoffConfirm(phone.pass, { slotId: s.slotId });
  const take = () => lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret }).then((r) => { if (!("pass" in r) || !r.pass) throw new Error("no pass"); return r; });
  assert.equal(await race(take, take), 1);
});
