// Apple/Google identity-token verification for teams. WebCrypto and provider public keys only.
import { fromB64u, utf8 } from "./crypto.js";

export type Provider = "google" | "apple";
export interface TokenRules {
  audiences: { google: string[]; apple: string[] };
  fetch?: typeof fetch;
  now?: () => number;
  expirySkewSeconds?: number;
}

const KEYS = { google: "https://www.googleapis.com/oauth2/v3/certs", apple: "https://appleid.apple.com/auth/keys" } as const;
const ISSUERS: Record<Provider, string[]> = { google: ["https://accounts.google.com", "accounts.google.com"], apple: ["https://appleid.apple.com"] };
const SKEW_S = 120, AHEAD_S = 300, KEEP_MS = 3_600_000;

interface Jwk { kid: string; kty: string; n: string; e: string }
const buf = (b: Uint8Array): ArrayBuffer => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;

export function tokenChecker(r: TokenRules, refuse: (code: "token_invalid" | "token_unavailable") => never) {
  const doFetch = r.fetch ?? ((u: string) => fetch(u));
  const now = r.now ?? Date.now;
  const cache = new Map<Provider, { at: number; keys: Jwk[] }>();

  async function keysOf(provider: Provider, force: boolean): Promise<Jwk[]> {
    const hit = cache.get(provider);
    if (hit && !force && now() - hit.at < KEEP_MS) return hit.keys;
    try {
      const res = await doFetch(KEYS[provider]);
      if (!res.ok) return refuse("token_unavailable");
      const body = (await res.json()) as { keys?: Jwk[] };
      const keys = (body.keys ?? []).filter((k) => k.kty === "RSA" && typeof k.kid === "string" && typeof k.n === "string" && typeof k.e === "string");
      if (!keys.length) return refuse("token_unavailable");
      cache.set(provider, { at: now(), keys });
      return keys;
    } catch (e) {
      if (typeof (e as { code?: unknown }).code === "string") throw e; // a DOMException's code is a number
      return refuse("token_unavailable");
    }
  }

  /** The token's sub, once signature, issuer, audience, time and nonce hold; token_invalid otherwise, token_unavailable when the provider's keys cannot be fetched. */
  return async function check(provider: Provider, token: string, nonce: string): Promise<{ sub: string }> {
    if (typeof token !== "string" || token.length > 8192) return refuse("token_invalid");
    const parts = token.split(".");
    if (parts.length !== 3) return refuse("token_invalid");
    let head: { alg?: unknown; kid?: unknown }, claims: Record<string, unknown>, sig: Uint8Array;
    try {
      head = JSON.parse(new TextDecoder().decode(fromB64u(parts[0]!)));
      claims = JSON.parse(new TextDecoder().decode(fromB64u(parts[1]!)));
      sig = fromB64u(parts[2]!);
    } catch { return refuse("token_invalid"); }
    if (!head || head.alg !== "RS256" || typeof head.kid !== "string" || typeof claims !== "object" || claims === null) return refuse("token_invalid");
    let jwk = (await keysOf(provider, false)).find((k) => k.kid === head.kid);
    if (!jwk) jwk = (await keysOf(provider, true)).find((k) => k.kid === head.kid); // a rotated key: one refetch
    if (!jwk) return refuse("token_invalid");
    let ok = false;
    try {
      const key = await crypto.subtle.importKey("jwk", { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
      ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, buf(sig), buf(utf8(parts[0] + "." + parts[1])));
    } catch { ok = false; }
    if (!ok) return refuse("token_invalid");
    const t = Math.floor(now() / 1000);
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    const good = typeof claims.iss === "string" && ISSUERS[provider].includes(claims.iss)
      && aud.some((a) => typeof a === "string" && r.audiences[provider].includes(a))
      && typeof claims.exp === "number" && claims.exp > t - (r.expirySkewSeconds ?? SKEW_S)
      && typeof claims.iat === "number" && claims.iat <= t + AHEAD_S
      && typeof claims.sub === "string" && claims.sub !== "" && claims.sub.length <= 256
      && claims.nonce === nonce;
    return good ? { sub: claims.sub as string } : refuse("token_invalid");
  };
}
