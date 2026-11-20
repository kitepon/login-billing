// Testing entry (@kitepon/login-billing/testing). For a product's tests only: fake Apple/Google sign-in keys with a token
// maker, and fake App Store Server API / Google Play Developer API answers, served through one fetch you pass to the
// server part. The server and web entries never load this file. Nothing here talks to the network.
import { b64u, b64uJson, hex, sha256, utf8 } from "../server/crypto.js";
import type { AppleStoreConfig } from "../server/stores/apple.js";
import type { GoogleStoreConfig } from "../server/stores/google.js";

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
    /** products answers by purchase token (acknowledge / consume update the record). */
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
  /** Empties the store state, the down flag and calls. */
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
    reset() {
      kit.apple = { transactions: {}, status: {}, renewal: {} };
      kit.google = { subscriptions: {}, products: {} };
      kit.down = false;
      kit.calls.length = 0;
    },
  };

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
    m = p.match(/purchases\/products\/([^/]+)\/tokens\/(.+)$/);
    if (m) return kit.google.products[m[2]!] ? json(kit.google.products[m[2]!]) : json({}, 404);
    return json({}, 404);
  }

  return kit;
}
