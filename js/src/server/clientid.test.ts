// Contract 1.27: a Google client id is taken with or without ".apps.googleusercontent.com" and used in its full form everywhere.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createLoginBilling, MemoryStorage, type LoginBillingConfig } from "./index.js";
import { SUB } from "../testing/fixtures.js";
import { createTestKit } from "../testing/index.js";

const SUFFIX = ".apps.googleusercontent.com";
const LOOPBACK = "http://127.0.0.1:53111/Qm9vdHN0cmFwUmV0dXJuUGF0aA";
const SECRET = "device-secret-0123456789abcdef";
let clock = Date.parse("2026-11-22T00:00:00Z");
const now = () => clock;
const kit = await createTestKit({ now });
let storage: MemoryStorage;
beforeEach(() => { storage = new MemoryStorage(now); kit.reset(); });

const sha = async (s: string) => Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))).toString("hex");
const make = (extra: Partial<LoginBillingConfig>) => createLoginBilling({
  signIn: { apple: ["dev.example.app"] },
  stores: { apple: kit.appleStore("dev.example.app"), google: kit.googleStore("dev.example.app") },
  products: [],
  kKey: new Uint8Array(32).fill(7),
  passKeys: { current: { id: "k1", key: new Uint8Array(32).fill(9) } },
  storage,
  fetch: kit.fetch,
  now,
  ...extra,
});
const web = (clientId: string) => ({ webSignIn: { publicOrigin: "https://app.example", google: { clientId, clientSecret: "lb-test-web-secret" }, apple: kit.webClients().apple, returns: { loopback: true } } });

async function googleWebSignIn(lb: ReturnType<typeof make>) {
  const started = (await lb.webSignInStart({ provider: "google", return: LOOPBACK, secretHash: await sha(SECRET) }, "/auth/v1/websignin/callback")) as { loginId: string; providerUrl: string };
  const back = new URL(await kit.signInAtProvider(started.providerUrl, { sub: SUB }));
  const cb = await lb.webSignInCallback({ code: back.searchParams.get("code") ?? undefined, state: back.searchParams.get("state") ?? undefined });
  assert.ok("location" in cb, "redirected back");
  const result = new URL(cb.location).searchParams.get("result");
  assert.ok(result, "a result, not an error: " + cb.location);
  return { started, taken: await lb.webSignInTake({ loginId: started.loginId, secret: SECRET, resultCode: result }) };
}

test("1.27 a short Google web client id: the provider address and the exchange carry the full form, and the full-form aud is accepted", async () => {
  const lb = make(web("lb-test-web"));
  const { started, taken } = await googleWebSignIn(lb);
  assert.equal(new URL(started.providerUrl).searchParams.get("client_id"), "lb-test-web" + SUFFIX);
  assert.equal(taken.k, await lb.deriveK("google", SUB));
});

test("1.27 a full Google web client id is left as it is", async () => {
  const lb = make(web("lb-test-web" + SUFFIX));
  const { started } = await googleWebSignIn(lb);
  assert.equal(new URL(started.providerUrl).searchParams.get("client_id"), "lb-test-web" + SUFFIX);
});

test("1.27 a short form in signIn.google[]: a native id token (aud always in the full form) is accepted; a full form stays", async () => {
  for (const listed of ["123-android", "123-android" + SUFFIX]) {
    const lb = make({ signIn: { google: [listed] } });
    const { nonce } = await lb.signInNonce();
    const idToken = await kit.googleIdToken({ aud: "123-android" + SUFFIX, sub: SUB, nonce });
    const r = await lb.signIn({ provider: "google", idToken, nonce });
    assert.equal(r.k, await lb.deriveK("google", SUB), listed);
  }
});

test("1.27 no other audience: a token for another client is still refused", async () => {
  const lb = make({ signIn: { google: ["123-android"] } });
  const { nonce } = await lb.signInNonce();
  const idToken = await kit.googleIdToken({ aud: "999-other" + SUFFIX, sub: SUB, nonce });
  await assert.rejects(lb.signIn({ provider: "google", idToken, nonce }), (e: { code?: string }) => e.code === "signin_invalid");
});
