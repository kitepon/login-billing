// Apple/Google identity-token verification for teams. WebCrypto and provider public keys only.
import { fromB64u, utf8 } from "./crypto.js";

export type Provider = "google" | "apple";
export interface TokenRules {
  audiences: { google: string[]; apple: string[] };
  fetch?: typeof fetch;
  now?: () => number;
  expirySkewSeconds?: number;
  /** A provider key fetch that takes longer is given up (default 10 s). */
  fetchTimeoutMs?: number;
  /** How long after a fetch an unknown `kid` does not fetch again (default 30 s). */
  refetchCooldownMs?: number;
}

const KEYS = { google: "https://www.googleapis.com/oauth2/v3/certs", apple: "https://appleid.apple.com/auth/keys" } as const;
const ISSUERS: Record<Provider, string[]> = { google: ["https://accounts.google.com", "accounts.google.com"], apple: ["https://appleid.apple.com"] };
const SKEW_S = 120, AHEAD_S = 300, KEEP_MS = 3_600_000, FETCH_TIMEOUT_MS = 10_000, REFETCH_COOLDOWN_MS = 30_000;

interface Jwk { kid: string; kty: string; n: string; e: string }
const buf = (b: Uint8Array): ArrayBuffer => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;

/** The provider and key id a token claims, unverified: only to fetch keys ahead of the check. */
export function tokenHint(token: string): { provider?: Provider; kid?: string } {
  if (token.length > 8192) return {};
  const part = (i: number): Record<string, unknown> => { try { return Object(JSON.parse(new TextDecoder().decode(fromB64u(token.split(".")[i] ?? "")))); } catch { return {}; } };
  const { kid } = part(0), { iss } = part(1);
  const provider = (["google", "apple"] as const).find((p) => ISSUERS[p].includes(iss as string));
  return { ...(provider ? { provider } : {}), ...(typeof kid === "string" ? { kid } : {}) };
}

export function tokenChecker(r: TokenRules, refuse: (code: "token_invalid" | "token_unavailable") => never) {
  const doFetch = r.fetch ?? ((u: string, init?: RequestInit) => fetch(u, init));
  const now = r.now ?? Date.now;
  const cache = new Map<Provider, { at: number; keys: Jwk[] }>();

  const inFlight = new Map<Provider, Promise<Jwk[]>>();

  /** The cached keys, or one fetch shared by everyone waiting: when the cache is empty or old, or lacks `kid` and the cooldown is over. */
  async function keysOf(provider: Provider, kid: string | undefined, allowFetch: boolean): Promise<Jwk[]> {
    const hit = cache.get(provider);
    if (hit && now() - hit.at < KEEP_MS && (kid === undefined || hit.keys.some((k) => k.kid === kid) || now() - hit.at < (r.refetchCooldownMs ?? REFETCH_COOLDOWN_MS))) return hit.keys;
    if (!allowFetch) return refuse("token_unavailable");
    let pending = inFlight.get(provider);
    if (!pending) inFlight.set(provider, (pending = fetchKeys(provider).finally(() => inFlight.delete(provider))));
    return pending;
  }

  async function fetchKeys(provider: Provider): Promise<Jwk[]> {
    try {
      const res = await doFetch(KEYS[provider], { signal: AbortSignal.timeout(r.fetchTimeoutMs ?? FETCH_TIMEOUT_MS) });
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
  async function check(provider: Provider, token: string, nonce: string, { allowFetch = true } = {}): Promise<{ sub: string }> {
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
    const jwk = (await keysOf(provider, head.kid, allowFetch)).find((k) => k.kid === head.kid);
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
  }
  /** Fetches ahead what a later check needs; it never fails (the check answers for itself, in its own place). */
  const warm = async (provider: Provider, kid?: string): Promise<void> => { try { await keysOf(provider, kid, true); } catch { /* see above */ } };
  return Object.assign(check, { warm });
}
