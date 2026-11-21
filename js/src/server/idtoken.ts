import { fromB64u, hex, jsonFromB64u, sha256, utf8, verifyRs256 } from "./crypto.js";
import { fail } from "./errors.js";
import type { Provider } from "./k.js";

const PROVIDERS: Record<Provider, { issuers: string[]; keysUrl: string }> = {
  apple: { issuers: ["https://appleid.apple.com"], keysUrl: "https://appleid.apple.com/auth/keys" },
  google: { issuers: ["https://accounts.google.com", "accounts.google.com"], keysUrl: "https://www.googleapis.com/oauth2/v3/certs" },
};
const KEYS_TTL_MS = 3600_000;
const PERSON_CLAIMS = ["email", "email_verified", "name", "given_name", "family_name", "picture", "locale", "hd"];
const SKEW_S = 60;

type Jwk = JsonWebKey & { kid?: string };

export class IdTokens {
  private readonly cache = new Map<Provider, { keys: Jwk[]; at: number }>();
  private static readonly MIN_REFETCH_MS = 60_000;
  constructor(private readonly fetchFn: typeof fetch, private readonly now: () => number) {}

  private async keys(provider: Provider, kid: string): Promise<Jwk | undefined> {
    const saved = this.cache.get(provider);
    const stale = !saved || this.now() - saved.at > KEYS_TTL_MS;
    // An unknown key id refetches at most once a minute, so random kids cannot make us hammer the provider.
    const unknownKid = !!saved && !saved.keys.some((k) => k.kid === kid) && this.now() - saved.at >= IdTokens.MIN_REFETCH_MS;
    if (stale || unknownKid) {
      let res: Response;
      try { res = await this.fetchFn(PROVIDERS[provider].keysUrl, { signal: AbortSignal.timeout(10_000) }); } catch { return fail("internal"); }
      if (!res.ok) return fail("internal");
      const body = (await res.json().catch(() => ({}))) as { keys?: Jwk[] };
      this.cache.set(provider, { keys: Array.isArray(body.keys) ? body.keys : [], at: this.now() });
    }
    return this.cache.get(provider)!.keys.find((k) => k.kid === kid);
  }

  /**
   * Verifies an Apple or Google id token and returns the subject only. Every other claim (e-mail, name, picture)
   * stays inside this function and is dropped; nothing here is logged.
   */
  async subject(provider: Provider, token: string, audiences: string[], nonce?: string, options: { noPersonClaims?: boolean } = {}): Promise<string> {
    // The detail names the failed check only (1.21, the web way's reason); a malformed token counts as its signature.
    if (!Object.hasOwn(PROVIDERS, provider) || typeof token !== "string" || token.length > 8192) return fail("signin_invalid", "signature");
    const parts = token.split(".");
    if (parts.length !== 3) return fail("signin_invalid", "signature");
    let header: Record<string, unknown>;
    let claims: Record<string, unknown>;
    let signature: Uint8Array;
    try {
      header = jsonFromB64u(parts[0]!) as Record<string, unknown>;
      claims = jsonFromB64u(parts[1]!) as Record<string, unknown>;
      signature = fromB64u(parts[2]!);
    } catch { return fail("signin_invalid", "signature"); }
    if (header.alg !== "RS256" || typeof header.kid !== "string") return fail("signin_invalid", "signature");
    const jwk = await this.keys(provider, header.kid);
    if (!jwk) return fail("signin_invalid", "signature");
    let ok = false;
    try { ok = await verifyRs256(jwk, parts[0] + "." + parts[1], signature); } catch { ok = false; }
    if (!ok) return fail("signin_invalid", "signature");
    const now = Math.floor(this.now() / 1000);
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!PROVIDERS[provider].issuers.includes(claims.iss as string)) return fail("signin_invalid", "issuer");
    if (!aud.some((a) => audiences.includes(a as string))) return fail("signin_invalid", "audience");
    if (typeof claims.exp !== "number" || claims.exp + SKEW_S < now) return fail("signin_invalid", "expiry");
    if (typeof claims.sub !== "string" || !claims.sub) return fail("signin_invalid", "signature");
    // The id-only route promises that no e-mail or name reached the server: refuse a token that carries one.
    if (options.noPersonClaims && PERSON_CLAIMS.some((c) => c in claims)) return fail("signin_email_refused");
    // Apple carries the SHA-256 hex of the server-issued nonce, Google the nonce itself. No other form is accepted.
    if (nonce !== undefined) {
      const expected = provider === "apple" ? hex(await sha256(utf8(nonce))) : nonce;
      if (claims.nonce !== expected) return fail("signin_invalid", "nonce");
    }
    return claims.sub;
  }
}
