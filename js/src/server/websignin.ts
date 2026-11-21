import { b64u, es256Signer, sha256, signJwt, utf8, hex, type JwtSigner } from "./crypto.js";
import { fail } from "./errors.js";
import type { Provider } from "./k.js";

/**
 * Web sign-in (contract 1.20): the provider's authorization-code page in the system browser, returning to the operator's callback,
 * which redirects that same browser to the return the device gave at start.
 */
export type WebSignInConfig = {
  /** The operator's own https origin on a real domain; the callback is publicOrigin + prefix + "/websignin/callback". */
  publicOrigin: string;
  /** A Google client of type Web; its id is accepted as an id-token audience without being listed in signIn.google. */
  google?: { clientId: string; clientSecret: string };
  /** Sign in with Apple for the web: the Services ID (in the apps' team; accepted as an audience), Team ID, key id, private key (.p8 PKCS#8 PEM). */
  apple?: { servicesId: string; teamId: string; keyId: string; privateKey: string };
  /** The only places a result is ever redirected to. */
  returns: { loopback?: boolean; links?: string[]; sessionSchemes?: string[] };
};

const GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN = "https://oauth2.googleapis.com/token";
const GOOGLE_REVOKE = "https://oauth2.googleapis.com/revoke";
const APPLE_AUTH = "https://appleid.apple.com/auth/authorize";
const APPLE_TOKEN = "https://appleid.apple.com/auth/token";
const form = { "content-type": "application/x-www-form-urlencoded" };
const LOOPBACK_PATH = /^\/[A-Za-z0-9_-]{16,128}$/;

/**
 * The strict return check (contract 1.20): loopback is http, host exactly 127.0.0.1, an explicit port, no user info, one random path segment,
 * no query or fragment, and written exactly as the URL parser writes it; a link matches a configured https address exactly;
 * a session scheme is one of the configured schemes. Nothing else.
 */
export function returnAllowed(ret: unknown, returns: WebSignInConfig["returns"]): ret is string {
  if (typeof ret !== "string" || ret.length > 2048) return false;
  if ((returns.links ?? []).includes(ret)) return ret.startsWith("https://");
  let u: URL;
  try { u = new URL(ret); } catch { return false; }
  if (returns.loopback && u.protocol === "http:") {
    return u.hostname === "127.0.0.1" && u.port !== "" && !u.username && !u.password && !u.search && !u.hash && LOOPBACK_PATH.test(u.pathname) && u.href === ret;
  }
  const scheme = u.protocol.slice(0, -1);
  return scheme !== "http" && scheme !== "https" && (returns.sessionSchemes ?? []).includes(scheme);
}

/** ret with one parameter added (before a fragment); the stored return is never otherwise changed. */
export function withParam(ret: string, name: string, value: string): string {
  const hash = ret.indexOf("#");
  const [base, frag] = hash < 0 ? [ret, ""] : [ret.slice(0, hash), ret.slice(hash)];
  return base + (base.includes("?") ? "&" : "?") + name + "=" + encodeURIComponent(value) + frag;
}

/** An OAuth error code as RFC 6749 spells them; anything else is "other". */
const oauthCode = (error: unknown, ok: boolean) => (typeof error === "string" && /^[a-z_]{1,40}$/.test(error) ? error : ok ? "no_id_token" : "other");

export const pkceChallenge = async (verifier: string) => b64u(await sha256(utf8(verifier)));

/** Google: scope openid, S256 PKCE, the nonce as is. Apple: query mode, no scope, the SHA-256 hex of the nonce (as the native sheet). */
export async function providerUrl(provider: Provider, config: WebSignInConfig, p: { state: string; nonce: string; verifier?: string; redirectUri: string }): Promise<string> {
  if (provider === "google") {
    const q = new URLSearchParams({ client_id: config.google!.clientId, redirect_uri: p.redirectUri, response_type: "code", scope: "openid", state: p.state, nonce: p.nonce, code_challenge: await pkceChallenge(p.verifier!), code_challenge_method: "S256", prompt: "select_account" });
    return GOOGLE_AUTH + "?" + q.toString();
  }
  const q = new URLSearchParams({ client_id: config.apple!.servicesId, redirect_uri: p.redirectUri, response_type: "code", response_mode: "query", state: p.state, nonce: hex(await sha256(utf8(p.nonce))) });
  return APPLE_AUTH + "?" + q.toString();
}

/** Exchanges the code for the id token. Tokens of Google that reach person data are revoked here; nothing else is kept. */
export class CodeExchange {
  private appleSigner?: Promise<JwtSigner>;

  constructor(private readonly config: WebSignInConfig, private readonly fetchFn: typeof fetch, private readonly now: () => number) {}

  private async appleSecret(): Promise<string> {
    const a = this.config.apple!;
    this.appleSigner ??= es256Signer(a.privateKey);
    const iat = Math.floor(this.now() / 1000);
    // Made per exchange and short-lived; Apple accepts at most 6 months.
    return signJwt({ alg: "ES256", kid: a.keyId }, { iss: a.teamId, iat, exp: iat + 300, aud: "https://appleid.apple.com", sub: a.servicesId }, await this.appleSigner);
  }

  async idToken(provider: Provider, code: string, redirectUri: string, verifier?: string): Promise<string> {
    if (!code || code.length > 2048) return fail("signin_invalid");
    const body = provider === "google"
      ? new URLSearchParams({ code, client_id: this.config.google!.clientId, client_secret: this.config.google!.clientSecret, grant_type: "authorization_code", redirect_uri: redirectUri, code_verifier: verifier! })
      : new URLSearchParams({ code, client_id: this.config.apple!.servicesId, client_secret: await this.appleSecret(), grant_type: "authorization_code", redirect_uri: redirectUri });
    const res = await this.fetchFn(provider === "google" ? GOOGLE_TOKEN : APPLE_TOKEN, { method: "POST", headers: form, body: body.toString(), signal: AbortSignal.timeout(15_000) });
    const answer = (await res.json().catch(() => ({}))) as { id_token?: unknown; access_token?: unknown; refresh_token?: unknown };
    if (provider === "google") {
      const grants = [answer.access_token, answer.refresh_token].filter((t): t is string => typeof t === "string" && t.length > 0);
      // Best effort, as the id-only route: the grant is openid only, and it is dropped from memory either way.
      await Promise.all(grants.map((t) => this.fetchFn(GOOGLE_REVOKE, { method: "POST", headers: form, body: "token=" + encodeURIComponent(t), signal: AbortSignal.timeout(10_000) }).catch(() => undefined)));
    }
    // The provider's OAuth error code (RFC 6749 5.2: invalid_grant, invalid_client, redirect_uri_mismatch ...), nothing else of its answer.
    if (!res.ok || typeof answer.id_token !== "string") return fail("signin_invalid", "exchange:" + oauthCode((answer as { error?: unknown }).error, res.ok));
    return answer.id_token;
  }
}
