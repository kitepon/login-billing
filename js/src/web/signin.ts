// The browser signs in itself on the product's web page (contract 1.57): Google through its OAuth popup (scope openid only: never Google Identity Services, whose credential carries e-mail, name and picture) and Apple through Sign in with Apple JS (no scope).
// Thin glue over the page's window: it returns the identity token, which only the QR carries. Nothing is logged and errors carry codes only.
import { b64u, BrowserError, randomBytes } from "./codec.js";

const GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth";
const POPUP_MS = 5 * 60_000;
const POLL_MS = 200;

/** The id_token in the fragment the popup returned with, once its state is the one asked for. */
export function readGoogleFragment(hash: string, state: string): string {
  const p = new URLSearchParams(hash.replace(/^#/, ""));
  if (p.get("state") !== state) throw new BrowserError("state_mismatch");
  const token = p.get("id_token");
  if (!token) throw new BrowserError("sign_in_failed");
  return token;
}

export interface GoogleOptions {
  /** The product's web client id. It must be among the phone's audiences. */
  clientId: string;
  /** The page's own origin and path, registered as the client's redirect URI. */
  redirectUri: string;
}

/** Opens Google's popup and resolves with the id_token when it returns to this page's origin; the popup is closed. Rejects when the popup cannot open or is closed, and after 5 minutes. */
export function signInGoogle(o: GoogleOptions, nonce: string): Promise<string> {
  const state = b64u(randomBytes(16));
  const url = GOOGLE_AUTH + "?" + new URLSearchParams({ client_id: o.clientId, redirect_uri: o.redirectUri, response_type: "id_token", scope: "openid", nonce, state, prompt: "select_account" });
  const popup = window.open(url, "login-billing-google", "popup,width=500,height=650");
  if (!popup) return Promise.reject(new BrowserError("popup_blocked"));
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const end = (f: () => void) => { clearInterval(timer); popup.close(); f(); };
    const timer = setInterval(() => {
      if (popup.closed) return end(() => reject(new BrowserError("popup_closed")));
      if (Date.now() - started > POPUP_MS) return end(() => reject(new BrowserError("sign_in_timeout")));
      let hash: string;
      try {
        if (popup.location.origin !== window.location.origin) return;
        hash = popup.location.hash;
      } catch {
        return; // still on Google's origin: reading it is refused
      }
      if (!hash) return;
      end(() => { try { resolve(readGoogleFragment(hash, state)); } catch (e) { reject(e); } });
    }, POLL_MS);
  });
}

interface AppleAuth {
  init(o: { clientId: string; redirectURI: string; state: string; nonce: string; usePopup: true }): void;
  signIn(): Promise<{ authorization: { id_token: string; state?: string } }>;
}

export interface AppleOptions {
  /** The product's Services ID. It must be among the phone's audiences. */
  clientId: string;
  redirectUri: string;
}

/** Sign in with Apple JS (the product loads its script) in its popup, no scope. Resolves with the id_token. */
export async function signInApple(o: AppleOptions, nonce: string): Promise<string> {
  const auth = (globalThis as { AppleID?: { auth: AppleAuth } }).AppleID?.auth;
  if (!auth) throw new BrowserError("apple_js_missing");
  const state = b64u(randomBytes(16));
  auth.init({ clientId: o.clientId, redirectURI: o.redirectUri, state, nonce, usePopup: true });
  let r;
  try {
    r = await auth.signIn();
  } catch (e) {
    const code = (e as { error?: unknown } | null)?.error;
    throw new BrowserError(code === "popup_closed_by_user" ? "popup_closed" : "sign_in_failed");
  }
  if (r.authorization.state !== state) throw new BrowserError("state_mismatch"); // 1.59: a result with no state is no result of ours
  if (!r.authorization.id_token) throw new BrowserError("sign_in_failed");
  return r.authorization.id_token;
}
