// The browser signs in itself on the product's web page (contract 1.67, docs/keyholes.md): the same tab goes to Google or Apple and comes back with the identity token in the URL fragment. No popup, no Apple JS, no Google Identity Services.
// The token (which only the QR or a sealed reply carries) is read from the fragment, the fragment is removed from the address before anything else, and the one record kept across the trip (sessionStorage) holds no personal data and is removed at the return.
// Nothing is logged and errors carry codes only.
import { b64u, BrowserError, randomBytes } from "./codec.js";
import type { Provider } from "./device.js";

const GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth";
const APPLE_AUTH = "https://appleid.apple.com/auth/authorize";
const TTL_MS = 600_000;

export interface RedirectOptions {
  provider: Provider;
  /** Google's web client id, or Apple's Services ID. It must be among the phone's audiences. */
  clientId: string;
  /** The page that receives the return: the same origin as the current page, registered with the provider. */
  redirectUri: string;
}

/** What a redirect needs from the page; the defaults are the browser's own (`browserHost`), a test gives its own. */
export interface RedirectHost {
  storage: Pick<Storage, "getItem" | "setItem" | "removeItem">;
  location: Pick<Location, "origin" | "hash" | "search" | "pathname" | "assign">;
  replaceUrl(url: string): void;
  now?(): number;
}

export const browserHost = (): RedirectHost => ({
  storage: window.sessionStorage,
  location: window.location,
  replaceUrl: (url) => window.history.replaceState(null, "", url),
  now: () => Date.now(),
});

/** The part of a pending record every flow has; a flow adds its own fields. */
export interface Pending { kind: string; provider: Provider; clientId: string; redirectUri: string; nonce: string; state: string; at: number }

const encode = (p: [string, string][]): string => p.map(([k, v]) => k + "=" + encodeURIComponent(v)).join("&");

/** The address of the provider's page. Apple's response_type has its space as %20 (never +), response_mode fragment and no scope. */
export function authorizeUrl(o: RedirectOptions, nonce: string, state: string): string {
  return o.provider === "google"
    ? GOOGLE_AUTH + "?" + encode([["client_id", o.clientId], ["redirect_uri", o.redirectUri], ["response_type", "id_token"], ["scope", "openid"], ["nonce", nonce], ["state", state], ["prompt", "select_account"]])
    : APPLE_AUTH + "?" + encode([["client_id", o.clientId], ["redirect_uri", o.redirectUri], ["response_type", "code id_token"], ["response_mode", "fragment"], ["state", state], ["nonce", nonce]]);
}

/** Refuses another provider, and a redirect address that is not on this page's origin, before anything is stored or opened. */
export function checkRedirect(host: RedirectHost, o: RedirectOptions): void {
  if (o.provider !== "google" && o.provider !== "apple") throw new BrowserError("provider_invalid");
  let origin: string | undefined;
  try { origin = new URL(o.redirectUri).origin; } catch { /* refused below */ }
  if (typeof o.clientId !== "string" || o.clientId === "" || origin === undefined || origin !== host.location.origin) throw new BrowserError("redirect_uri_invalid");
}

/** Keeps the record (replacing a stale one) and takes this tab to the provider. */
export function startRedirect<X extends object>(host: RedirectHost, key: string, o: RedirectOptions, kind: string, nonce: string, extra: X): void {
  checkRedirect(host, o);
  const state = b64u(randomBytes(16));
  const record: Pending & X = { ...extra, kind, provider: o.provider, clientId: o.clientId, redirectUri: o.redirectUri, nonce, state, at: (host.now ?? Date.now)() };
  host.storage.setItem(key, JSON.stringify(record));
  host.location.assign(authorizeUrl(o, nonce, state));
}

/** undefined: no record of this kind (nothing is touched). "exit": the page came back with no return (the Back button): the record is removed. Otherwise the record and the token, the record removed and the fragment gone from the address. */
export type Returned<X> = { rec: Pending & X; token: string } | "exit" | undefined;

export function takeRedirect<X extends object>(host: RedirectHost, key: string, kind: string): Returned<X> {
  const raw = host.storage.getItem(key);
  if (raw === null) return undefined;
  let rec: (Pending & X) | undefined;
  try {
    const v = JSON.parse(raw) as Pending & X;
    if (typeof v === "object" && v !== null && typeof v.kind === "string") rec = v;
  } catch { /* removed below */ }
  if (!rec) { host.storage.removeItem(key); return "exit"; }
  if (rec.kind !== kind) return undefined;
  const h = new URLSearchParams(host.location.hash.replace(/^#/, ""));
  const q = new URLSearchParams(host.location.search);
  // The token is read from the fragment only; a provider's error with its state may come in the query when the fragment is empty.
  const fromQuery = ![...h.keys()].length && q.has("error") && q.has("state");
  const p = fromQuery ? q : h;
  if (!p.has("state") && !p.has("id_token") && !p.has("error")) { host.storage.removeItem(key); return "exit"; }
  host.replaceUrl(host.location.pathname + host.location.search);
  host.storage.removeItem(key);
  if ((host.now ?? Date.now)() - rec.at > TTL_MS) throw new BrowserError("sign_in_timeout");
  if (typeof rec.state !== "string" || p.get("state") !== rec.state) throw new BrowserError("state_mismatch");
  const error = p.get("error");
  if (error !== null) throw new BrowserError(error === "access_denied" || error === "user_cancelled_authorize" ? "sign_in_cancelled" : "sign_in_failed");
  const token = h.get("id_token"); // Apple's code in the fragment is never read
  if (!token) throw new BrowserError("sign_in_failed");
  return { rec, token };
}
