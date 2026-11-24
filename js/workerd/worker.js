// Smoke only, never deploy: constant keys and an unauthenticated /demo-token route (h08). Smoke worker: the server part bundled for workerd, on the library's Durable Object storage (1.20), as a product would run it.
import { createLoginBilling, createHandler, durableObjectStorage, LoginBillingStorageObject, DEFAULT_BUDGETS, createKeyholes, MemoryKeyholeStore } from "../dist/server/index.js";

/** A small nonce budget, so the smoke can fill that kind and see the others still work. */
export class LBStorage extends LoginBillingStorageObject {
  budgets = { ...DEFAULT_BUDGETS, nonce: 40 };
}

const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const enc = new TextEncoder();
let identity;
async function demoIdentity() {
  // A key made inside the isolate stands in for Apple's, so RS256 verification runs under workerd too.
  identity ??= crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]).then(async (pair) => ({ pair, jwk: { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "smoke" } }));
  return identity;
}

let lb;
let handler;
let webHandler;
let storeHandler;
function setup(env) {
  if (lb) return;
  // Store asking on workerd's own fetch (1.21, Mint): App Store Server API and Play Developer API, answered by the test kit outside.
  const storeLb = createLoginBilling({
    signIn: { apple: ["dev.example.app"] },
    stores: JSON.parse(env.STORES_JSON),
    products: [
      { productId: "monthly", store: "apple", kind: "subscription" },
      { productId: "monthly", store: "google", kind: "subscription" },
      { productId: "unlock", store: "google", kind: "one_time" },
    ],
    kKey: new Uint8Array(32).fill(7),
    passKeys: { current: { id: "k1", key: new Uint8Array(32).fill(9) } },
    storage: durableObjectStorage(env.LB_STORAGE, "store"),
  });
  storeHandler = createHandler(storeLb, { prefix: "/store/v1" });
  // Web sign-in on workerd's own fetch (1.21): the token exchange and the provider keys leave through the runtime, so its rules apply.
  const webLb = createLoginBilling({
    signIn: { google: [] },
    products: [{ productId: "monthly", store: "apple", kind: "subscription" }],
    kKey: new Uint8Array(32).fill(7),
    passKeys: { current: { id: "k1", key: new Uint8Array(32).fill(9) } },
    billing: "off",
    storage: durableObjectStorage(env.LB_STORAGE, "web"),
    webSignIn: {
      publicOrigin: "https://x",
      google: { clientId: "lb-test-web.apps.googleusercontent.com", clientSecret: "lb-test-web-secret" },
      // The test kit's fake Sign in with Apple key, handed in by the smoke as a binding: the ES256 client secret is signed under workerd.
      apple: { servicesId: "dev.example.web", teamId: "LBTEAM0000", keyId: "LBWEBKEY00", privateKey: env.APPLE_WEB_KEY },
      returns: { loopback: true },
    },
  });
  webHandler = createHandler(webLb, { prefix: "/web/v1" });
  lb = createLoginBilling({
  signIn: { apple: ["dev.example.app"] },
  products: [{ productId: "monthly", store: "apple", kind: "subscription" }],
  kKey: new Uint8Array(32).fill(7),
  passKeys: { current: { id: "k1", key: new Uint8Array(32).fill(9) } },
  billing: "off",
  storage: durableObjectStorage(env.LB_STORAGE),
  fetch: async (url, init) => String(url).startsWith("https://appleid.apple.com/auth/keys") ? Response.json({ keys: [(await demoIdentity()).jwk] }) : fetch(url, init),
  });
  handler = createHandler(lb, { prefix: "/auth/v1", origins: ["https://app.example"] });
}

// Keyholes (1.47) under workerd: ECDSA P-256 raw-point import and verify, SHA-256, and the routes. The product's prefix stays in the signed path.
let keyholes;
const keyholesFor = () => (keyholes ??= createKeyholes({ appId: "dev.example.app", origin: "https://x", store: new MemoryKeyholeStore() }));

export default {
  async fetch(request, env) {
    setup(env);
    const url = new URL(request.url);
    if (url.pathname === "/k") return Response.json({ k: await lb.deriveK("apple", url.searchParams.get("s") ?? "") });
    if (url.pathname === "/demo-token") {
      const { pair } = await demoIdentity();
      const nonce = url.searchParams.get("nonce");
      const hashed = [...new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(nonce)))].map((x) => x.toString(16).padStart(2, "0")).join("");
      const input = b64(enc.encode(JSON.stringify({ alg: "RS256", kid: "smoke" }))) + "." + b64(enc.encode(JSON.stringify({ iss: "https://appleid.apple.com", aud: "dev.example.app", sub: "smoke-subject", exp: Math.floor(Date.now() / 1000) + 600, nonce: hashed })));
      return Response.json({ idToken: input + "." + b64(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, enc.encode(input))) });
    }
    if (url.pathname.startsWith("/kh/")) return keyholesFor().handle({ method: request.method, path: url.pathname + url.search, headers: request.headers, body: new Uint8Array(await request.arrayBuffer()) });
    if (url.pathname.startsWith("/store/")) return (await storeHandler.handle(request)) ?? new Response("not found", { status: 404 });
    if (url.pathname.startsWith("/web/")) return (await webHandler.handle(request)) ?? new Response("not found", { status: 404 });
    return (await handler.handle(request)) ?? new Response("not found", { status: 404 });
  },
};
