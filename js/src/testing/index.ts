// Testing entry (@kitepon/login-billing/testing). For a product's tests only: fake Apple/Google sign-in keys with a token
// maker, and fake App Store Server API / Google Play Developer API answers, served through one fetch you pass to the
// server part. The server and web entries never load this file. Nothing here talks to the network.
import { b64u, b64uJson, hex, sha256, utf8 } from "../server/crypto.js";
import type { AppleStoreConfig } from "../server/stores/apple.js";
import type { GoogleStoreConfig } from "../server/stores/google.js";
import type { WebSignInConfig } from "../server/websignin.js";

export type FakeAppleTransaction = {
  transactionId: string;
  originalTransactionId: string;
  productId: string;
  bundleId: string;
  type?: string;
  quantity?: number;
  expiresDate?: number;
  revocationDate?: number;
  appAccountToken?: string;
  /** Known only to the sandbox environment (TestFlight, review). */
  sandbox?: boolean;
};

export type TestKit = {
  /** Give this to the server part as config.fetch. Unknown hosts answer 404. */
  fetch: typeof fetch;
  /** "METHOD host/path" of every call, for assertions. */
  calls: string[];
  apple: {
    /** By transactionId. */
    transactions: Record<string, FakeAppleTransaction>;
    /** Subscription status by originalTransactionId (1 active, 2 expired, 3 billing retry, 4 grace, 5 revoked). Default 1. */
    status: Record<string, number>;
    /** Renewal info by originalTransactionId (gracePeriodExpiresDate in ms). */
    renewal: Record<string, { gracePeriodExpiresDate?: number }>;
  };
  google: {
    /** subscriptionsv2 answers by purchase token (acknowledge updates acknowledgementState). */
    subscriptions: Record<string, Record<string, unknown>>;
    /**
     * One-time purchases by purchase token: { productId (the product Google states; 1.34 productsv2), purchaseState 0 purchased, 1 cancelled,
     * 2 pending, consumptionState 1 consumed, acknowledgementState 1 acknowledged, quantity, orderId, obfuscatedExternalAccountId }.
     * Answered in the productsv2 shape; acknowledge / consume update the record.
     */
    products: Record<string, Record<string, unknown>>;
  };
  /** true: both store APIs answer 503 (store unreachable). */
  down: boolean;
  appleStore(bundleId: string): AppleStoreConfig;
  googleStore(packageName: string): GoogleStoreConfig;
  /** Any claims, signed with the fake key (RS256, kid "lb-test" unless given). */
  signIdToken(claims: Record<string, unknown>, kid?: string): Promise<string>;
  /** A Sign in with Apple id token whose nonce claim is sha256hex(nonce), as the apple part makes it. */
  appleIdToken(o: { aud: string; sub: string; nonce?: string; claims?: Record<string, unknown> }): Promise<string>;
  /** A Google id token whose nonce claim is the nonce itself. */
  googleIdToken(o: { aud: string; sub: string; nonce?: string; claims?: Record<string, unknown> }): Promise<string>;
  /** 1.20: fake web clients for config.webSignIn (Google web client, Apple Services ID with a fake Sign in with Apple key). */
  webClients(): Required<Pick<WebSignInConfig, "google" | "apple">>;
  /**
   * 1.20: acts as the person at the provider's page opened from providerUrl: answers the callback address the provider would redirect the
   * browser to (code and state, or error and state with cancel). The token endpoints in fetch then exchange that code once; Google checks PKCE.
   */
  signInAtProvider(providerUrl: string, person: { sub: string; claims?: Record<string, unknown>; cancel?: boolean }): Promise<string>;
  /** Empties the store state, the down flag, calls and unused provider codes. */
  reset(): void;
};

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const pem = (der: ArrayBuffer) => "-----BEGIN PRIVATE KEY-----\n" + (btoa(String.fromCharCode(...new Uint8Array(der))).match(/.{1,64}/g) ?? []).join("\n") + "\n-----END PRIVATE KEY-----\n";
/** Store answers come over TLS and are not signature-checked by the library, so the fake JWS carries no real signature. */
const jws = (payload: Record<string, unknown>) => b64uJson({ alg: "ES256", x5c: [] }) + "." + b64uJson(payload) + ".c2ln";

export async function createTestKit(options: { now?: () => number } = {}): Promise<TestKit> {
  const now = options.now ?? Date.now;
  const signing = (await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", signing.publicKey);
  const appleKey = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const appleKeyPem = pem(await crypto.subtle.exportKey("pkcs8", appleKey.privateKey));
  const googleKey = (await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const googleKeyPem = pem(await crypto.subtle.exportKey("pkcs8", googleKey.privateKey));

  const kit: TestKit = {
    calls: [],
    apple: { transactions: {}, status: {}, renewal: {} },
    google: { subscriptions: {}, products: {} },
    down: false,
    fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
      const method = init?.method ?? (input instanceof Request ? input.method : "GET");
      kit.calls.push(method + " " + url.host + url.pathname);
      if (url.host === "appleid.apple.com" && url.pathname === "/auth/token") return tokenEndpoint("apple", init);
      if (url.host === "oauth2.googleapis.com" && url.pathname === "/token" && new URLSearchParams(String(init?.body ?? "")).get("grant_type") === "authorization_code") return tokenEndpoint("google", init);
      if (url.host === "appleid.apple.com" || url.host === "www.googleapis.com") return json({ keys: [{ ...jwk, kid: "lb-test", alg: "RS256", use: "sig" }] });
      if (url.host.startsWith("api.storekit")) return apple(url);
      if (url.host === "oauth2.googleapis.com") return json({ access_token: "lb-test-access", expires_in: 3600 });
      if (url.host === "androidpublisher.googleapis.com") return google(url, method);
      return json({}, 404);
    }) as typeof fetch,
    appleStore: (bundleId) => ({ bundleId, issuerId: "lb-test-issuer", keyId: "LBTEST", privateKey: appleKeyPem }),
    googleStore: (packageName) => ({ packageName, serviceAccount: { client_email: "lb-test@example.iam.gserviceaccount.com", private_key: googleKeyPem } }),
    async signIdToken(claims, kid = "lb-test") {
      const input = b64uJson({ alg: "RS256", kid, typ: "JWT" }) + "." + b64uJson(claims);
      return input + "." + b64u(new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", signing.privateKey, utf8(input) as BufferSource)));
    },
    async appleIdToken({ aud, sub, nonce, claims = {} }) {
      const t = Math.floor(now() / 1000);
      return kit.signIdToken({ iss: "https://appleid.apple.com", aud, sub, iat: t, exp: t + 600, ...(nonce !== undefined ? { nonce: hex(await sha256(utf8(nonce))) } : {}), ...claims });
    },
    async googleIdToken({ aud, sub, nonce, claims = {} }) {
      const t = Math.floor(now() / 1000);
      return kit.signIdToken({ iss: "https://accounts.google.com", aud, sub, iat: t, exp: t + 600, ...(nonce !== undefined ? { nonce } : {}), ...claims });
    },
    webClients: () => ({
      google: { clientId: "lb-test-web.apps.googleusercontent.com", clientSecret: "lb-test-web-secret" },
      apple: { servicesId: "dev.example.web", teamId: "LBTEAM0000", keyId: "LBWEBKEY00", privateKey: appleKeyPem },
    }),
    async signInAtProvider(providerUrl, person) {
      const u = new URL(providerUrl);
      const provider = u.host === "appleid.apple.com" ? "apple" : "google";
      const q = u.searchParams;
      const back = new URL(q.get("redirect_uri")!);
      if (person.cancel) {
        back.searchParams.set("error", provider === "apple" ? "user_cancelled_authorize" : "access_denied");
      } else {
        const code = "lb-test-code-" + b64u(crypto.getRandomValues(new Uint8Array(12)));
        codes.set(code, { provider, clientId: q.get("client_id")!, redirectUri: q.get("redirect_uri")!, challenge: q.get("code_challenge") ?? undefined, nonce: q.get("nonce") ?? undefined, sub: person.sub, claims: person.claims ?? {} });
        back.searchParams.set("code", code);
      }
      back.searchParams.set("state", q.get("state")!);
      return back.href;
    },
    reset() {
      codes.clear();
      kit.apple = { transactions: {}, status: {}, renewal: {} };
      kit.google = { subscriptions: {}, products: {} };
      kit.down = false;
      kit.calls.length = 0;
    },
  };

  /** Provider codes made by signInAtProvider: one use, as at the providers. */
  const codes = new Map<string, { provider: "apple" | "google"; clientId: string; redirectUri: string; challenge?: string; nonce?: string; sub: string; claims: Record<string, unknown> }>();

  async function tokenEndpoint(provider: "apple" | "google", init?: RequestInit): Promise<Response> {
    const f = new URLSearchParams(String(init?.body ?? ""));
    const c = codes.get(f.get("code") ?? "");
    codes.delete(f.get("code") ?? "");
    const bad = json({ error: "invalid_grant" }, 400);
    if (!c || c.provider !== provider || c.clientId !== f.get("client_id") || c.redirectUri !== f.get("redirect_uri") || !f.get("client_secret")) return bad;
    if (provider === "apple" && (f.get("client_secret") ?? "").split(".").length !== 3) return bad;
    if (provider === "google" && (!c.challenge || b64u(await sha256(utf8(f.get("code_verifier") ?? ""))) !== c.challenge)) return bad;
    const t = Math.floor(now() / 1000);
    // The nonce claim is the URL's nonce as sent (Apple's web flow does not hash it; the library sent the hash already).
    const id_token = await kit.signIdToken({ iss: provider === "apple" ? "https://appleid.apple.com" : "https://accounts.google.com", aud: provider === "google" && !c.clientId.endsWith(".apps.googleusercontent.com") ? c.clientId + ".apps.googleusercontent.com" : c.clientId, sub: c.sub, iat: t, exp: t + 600, ...(c.nonce !== undefined ? { nonce: c.nonce } : {}), ...c.claims });
    return json({ id_token, access_token: "lb-test-provider-access", token_type: "Bearer", expires_in: 3600 });
  }

  function apple(url: URL): Response {
    if (kit.down) return new Response("", { status: 503 });
    const sandbox = url.host.includes("sandbox");
    let m = url.pathname.match(/^\/inApps\/v1\/transactions\/(\d+)$/);
    if (m) {
      const tx = kit.apple.transactions[m[1]!];
      return tx && !sandbox === !tx.sandbox ? json({ signedTransactionInfo: jws(tx) }) : json({}, 404);
    }
    m = url.pathname.match(/^\/inApps\/v1\/subscriptions\/(\d+)$/);
    if (m) {
      const original = m[1]!;
      const tx = Object.values(kit.apple.transactions).find((t) => t.originalTransactionId === original);
      if (!tx || !sandbox !== !tx.sandbox) return json({}, 404);
      return json({ data: [{ subscriptionGroupIdentifier: "lb-test", lastTransactions: [{ originalTransactionId: original, status: kit.apple.status[original] ?? 1, signedTransactionInfo: jws(tx), signedRenewalInfo: jws(kit.apple.renewal[original] ?? {}) }] }] });
    }
    return json({}, 404);
  }

  function google(url: URL, method: string): Response {
    if (kit.down) return new Response("", { status: 503 });
    const p = decodeURIComponent(url.pathname);
    let m = p.match(/purchases\/subscriptionsv2\/tokens\/(.+)$/);
    if (m) return kit.google.subscriptions[m[1]!] ? json(kit.google.subscriptions[m[1]!]) : json({}, 404);
    m = p.match(/purchases\/(subscriptions|products)\/([^/]+)\/tokens\/(.+):(acknowledge|consume)$/);
    if (m && method === "POST") {
      const sub = m[1] === "subscriptions";
      const rec = sub ? kit.google.subscriptions[m[3]!] : kit.google.products[m[3]!];
      if (!rec) return json({}, 404);
      if (m[4] === "acknowledge") rec.acknowledgementState = sub ? "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED" : 1;
      else rec.consumptionState = 1;
      return json({});
    }
    m = p.match(/purchases\/productsv2\/tokens\/(.+)$/);
    if (m) {
      // 1.34: the productsv2 answer, built from the record; a record without productId states no product.
      const r = kit.google.products[m[1]!] as Record<string, unknown> | undefined;
      if (!r) return json({}, 404);
      const line = { productId: r.productId, productOfferDetails: { quantity: r.quantity ?? 1, consumptionState: r.consumptionState === 1 ? "CONSUMPTION_STATE_CONSUMED" : "CONSUMPTION_STATE_YET_TO_BE_CONSUMED" } };
      return json({
        kind: "androidpublisher#productPurchaseV2",
        productLineItem: r.productId === undefined ? [] : [line],
        purchaseStateContext: { purchaseState: ["PURCHASED", "CANCELLED", "PENDING"][Number(r.purchaseState ?? 0)] },
        acknowledgementState: r.acknowledgementState === 1 ? "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED" : "ACKNOWLEDGEMENT_STATE_PENDING",
        ...(r.obfuscatedExternalAccountId ? { obfuscatedExternalAccountId: r.obfuscatedExternalAccountId } : {}),
        ...(r.orderId ? { orderId: r.orderId } : {}),
      });
    }
    return json({}, 404);
  }

  return kit;
}
