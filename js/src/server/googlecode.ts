import { fail } from "./errors.js";
import type { IdTokens } from "./idtoken.js";

/** Google id-only sign-in (off unless configured): a dedicated web client that never asks for email/profile. */
export type GoogleCodeConfig = { clientId: string; clientSecret: string };

const TOKEN = "https://oauth2.googleapis.com/token";
const REVOKE = "https://oauth2.googleapis.com/revoke";
const PERSON_SCOPES = /^(email|profile|https:\/\/www\.googleapis\.com\/auth\/userinfo\.(email|profile))$/;
const form = { "content-type": "application/x-www-form-urlencoded" };

/**
 * Exchanges an Android serverAuthCode (scope "openid" only) and returns the subject.
 * Refused when the grant or the id token shows an e-mail or a name. Access and refresh tokens are never kept: they are revoked here.
 */
export async function subjectFromGoogleCode(config: GoogleCodeConfig, code: unknown, tokens: IdTokens, fetchFn: typeof fetch): Promise<string> {
  if (typeof code !== "string" || !code || code.length > 2048) return fail("signin_invalid");
  let res: Response;
  try {
    res = await fetchFn(TOKEN, { method: "POST", headers: form, body: new URLSearchParams({ code, client_id: config.clientId, client_secret: config.clientSecret, grant_type: "authorization_code", redirect_uri: "" }).toString(), signal: AbortSignal.timeout(15_000) });
  } catch { return fail("internal"); }
  const body = (await res.json().catch(() => ({}))) as { id_token?: unknown; access_token?: unknown; refresh_token?: unknown; scope?: unknown };
  const grants = [body.access_token, body.refresh_token].filter((t): t is string => typeof t === "string" && t.length > 0);
  try {
    if (!res.ok || typeof body.id_token !== "string") return fail("signin_invalid");
    if (String(body.scope ?? "").split(/\s+/).some((s) => PERSON_SCOPES.test(s))) return fail("signin_email_refused");
    return await tokens.subject("google", body.id_token, [config.clientId], undefined, { noPersonClaims: true });
  } finally {
    // Best effort: a failed revoke cannot be repaired here, and the tokens are dropped from memory either way.
    await Promise.all(grants.map((t) => fetchFn(REVOKE, { method: "POST", headers: form, body: "token=" + encodeURIComponent(t), signal: AbortSignal.timeout(10_000) }).catch(() => undefined)));
  }
}
