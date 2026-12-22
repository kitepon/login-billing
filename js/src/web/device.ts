// A browser as a child (contract 1.57, docs/keyholes.md): one ECDSA P-256 key per account per browser profile, made non-extractable with WebCrypto.
// The identity token stays in the page and goes only into the QR; it is never sent to the product's server. Sign-in is a same-tab redirect (contract 1.67, signin.ts): startX leaves the page, finishX runs when it is back. Nothing is logged and errors carry codes only.
import { b64u, BrowserError, fromB64u, randomBytes, sha256, utf8 } from "./codec.js";
import type { KeyStore, StoredKey } from "./keystore.js";
import { qrSvg } from "./qr.js";
import { browserHost, checkRedirect, startRedirect, takeRedirect, type Pending, type RedirectHost, type RedirectOptions } from "./signin.js";

export type Provider = "google" | "apple";
export type Role = "parent" | "child";

export const KEY_HEADER = "Login-Billing-Key";
export const JOIN = "https://login-billing.kitepon.dev/join/";
const APP_ID = /^[A-Za-z0-9._-]{1,128}$/;
// 1.59: how long the browser's own consent for a phone's admit lasts.
const CONSENT_MS = 600_000;
export const EC = { name: "ECDSA", namedCurve: "P-256" } as const;
// Half the order of P-256: the library takes only the signature with the low s (docs/keyholes.md 11.8).
const N = BigInt("0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");

export const buf = (b: Uint8Array): ArrayBuffer => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
const num = (b: Uint8Array): bigint => b.reduce((n, x) => (n << 8n) | BigInt(x), 0n);

export function lowS(sig: Uint8Array): Uint8Array {
  const s = num(sig.subarray(32));
  if (s <= N / 2n) return sig;
  const out = sig.slice();
  out.set(hex32(N - s), 32);
  return out;
}
/** True when s is at most half the order (the only form the library takes). */
export const isLowS = (sig: Uint8Array): boolean => num(sig.subarray(32)) <= N / 2n;
const hex32 = (v: bigint): Uint8Array => Uint8Array.from(v.toString(16).padStart(64, "0").match(/../g)!, (h) => parseInt(h, 16));

/** The claims of a JWT, read without a check (the phone checks the token); undefined when it is not three parts of base64url and a JSON object. */
export function claims(token: string): Record<string, unknown> | undefined {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return undefined;
    const v: unknown = JSON.parse(new TextDecoder().decode(fromB64u(parts[1]!)));
    return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

/** A product's base URL for its routes (keysUrl, teamUrl): absolute, https, or http only for localhost, 127.0.0.1 and [::1]; anything else is url_invalid before a key is ever signed for it. */
export function checkBaseUrl(url: string): void {
  let u: URL;
  try { u = new URL(url); } catch { throw new BrowserError("url_invalid"); }
  const local = u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  if (!(u.protocol === "https:" || (u.protocol === "http:" && local)) || u.username !== "" || u.password !== "") throw new BrowserError("url_invalid");
}

/** The account a key was made for: a hash, so the browser keeps no subject. */
const accountOf = async (provider: Provider, sub: string): Promise<string> => b64u(await sha256(utf8(provider + "|" + sub)));

/** A public key as the 65-byte point, b64u. */
export const rawPub = async (key: CryptoKey): Promise<string> => b64u(new Uint8Array(await crypto.subtle.exportKey("raw", key)));

/** The value of the Login-Billing-Key header (docs/keyholes.md, signed request); `n` is the request nonce, chosen by the caller when something else must commit to it first (the team provider nonce). */
export async function signedHeader(appId: string, pair: CryptoKeyPair, method: string, url: string, body: Uint8Array, n: string = b64u(randomBytes(16)), offsetMs = 0): Promise<string> {
  const u = new URL(url);
  const k = await rawPub(pair.publicKey), t = String(Date.now() + offsetMs);
  const text = ["lbk1", "req", appId, k, method.toUpperCase(), u.pathname + u.search, b64u(await sha256(body)), u.origin, t, n].join("\n");
  const sig = lowS(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, buf(utf8(text)))));
  return `v1 k=${k} t=${t} n=${n} s=${b64u(sig)}`;
}

interface Entry { entry: string; role: Role }

export interface BrowserDeviceOptions {
  /** The product's keys routes up to and including the slash (for example https://api.example.com/p/keys/); me() and leave() post to <keysUrl>me and <keysUrl>leave. */
  keysUrl: string;
  fetch?: typeof fetch;
  /** 1.67: the page's sessionStorage, location and address bar; the browser's own when not given. */
  redirect?: RedirectHost;
}

export interface BrowserRequest {
  /** The request id: 16 bytes, b64u. */
  id: string;
  /** The lbw1 join link, the text of the QR. */
  qr: string;
  /** The QR as an SVG string (qrSvg). */
  svg: string;
}

export class BrowserDevice {
  private readonly doFetch: typeof fetch;
  constructor(readonly appId: string, private readonly store: KeyStore, private readonly options: BrowserDeviceOptions) {
    checkBaseUrl(options.keysUrl);
    this.doFetch = options.fetch ?? ((input, init) => fetch(input, init));
  }

  private rawPub(key: CryptoKey): Promise<string> { return rawPub(key); }

  /** The kept key's public point (65 bytes, b64u), or undefined when the browser keeps none. */
  async pub(): Promise<string | undefined> {
    const kept = await this.store.get();
    return kept && this.rawPub(kept.pair.publicKey);
  }

  /** The kept key's public point when it was made for this account, else undefined. */
  async forAccount(provider: Provider, sub: string): Promise<string | undefined> {
    const kept = await this.store.get();
    return kept && kept.account === (await accountOf(provider, sub)) ? this.rawPub(kept.pair.publicKey) : undefined;
  }

  async deleteKey(): Promise<void> { await this.store.delete(); await this.store.deletePending(); }

  /** The value of the Login-Billing-Key header for a request to `url`, signed with the kept key exactly as docs/keyholes.md 11.8. Only for the configured origin (keysUrl's): another is origin_invalid, as the other parts give none. */
  async header(method: string, url: string, body?: Uint8Array | string): Promise<string> {
    let origin: string | undefined;
    try { origin = new URL(url).origin; } catch { /* refused below */ }
    if (origin === undefined || origin !== new URL(this.options.keysUrl).origin) throw new BrowserError("origin_invalid");
    const kept = await this.store.get();
    if (!kept) throw new BrowserError("no_key");
    return this.sign(kept, method, url, typeof body === "string" ? utf8(body) : (body ?? new Uint8Array()));
  }

  /** 1.59: the browser's consent to be admitted into whatever entry the phone holds: its own key signs "lbk1/admit-consent/<appId>/<key>/<id>/<exp>" (low s). */
  private async consent(pair: CryptoKeyPair, key: string, id: string): Promise<{ exp: string; s: string }> {
    const exp = String(Date.now() + CONSENT_MS);
    const text = ["lbk1/admit-consent", this.appId, key, id, exp].join("/");
    return { exp, s: b64u(lowS(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, buf(utf8(text)))))) };
  }

  private sign(kept: StoredKey, method: string, url: string, body: Uint8Array): Promise<string> { return signedHeader(this.appId, kept.pair, method, url, body); }

  private async post(route: "me" | "leave"): Promise<Response> {
    const url = this.options.keysUrl + route, body = "{}";
    const kept = await this.store.get();
    if (!kept) throw new BrowserError("not_signed_in");
    const keyHeader = await this.sign(kept, "POST", url, utf8(body));
    try { return await this.doFetch(url, { redirect: "error", method: "POST", headers: { "content-type": "application/json", [KEY_HEADER]: keyHeader }, body }); } catch { throw new BrowserError("request_failed"); }
  }

  /** One try, at most 10 s; `keepalive` lets it end after the tab has gone. A failure leaves the keyhole until a parent signs the device out. */
  private sendLeave(url: string, keyHeader: string): void {
    try {
      void Promise.resolve(this.doFetch(url, { redirect: "error", method: "POST", headers: { "content-type": "application/json", [KEY_HEADER]: keyHeader }, body: "{}", keepalive: true, signal: AbortSignal.timeout(10_000) })).catch(() => undefined);
    } catch { /* as a rejection */ }
  }

  private host(): RedirectHost { return this.options.redirect ?? browserHost(); }
  private pendingKey(): string { return "login-billing:web:" + this.appId; }

  /** The return of a sign-in this device started (kind), or undefined when there is none or the person came back with nothing (Back: the pending key goes too). A failure drops the pending key as well. */
  private async returned<X extends object>(kind: string): Promise<{ rec: Pending & X; token: string } | undefined> {
    try {
      const r = takeRedirect<X>(this.host(), this.pendingKey(), kind);
      if (r === "exit") await this.store.deletePending();
      return typeof r === "object" ? r : undefined;
    } catch (e) {
      await this.store.deletePending().catch(() => undefined);
      throw e;
    }
  }

  /** keys/me: the entry and role of the kept key, or undefined while it is not admitted (not_signed_in). Any other refusal is thrown with the server's code. */
  async me(): Promise<{ entry: string; role: Role } | undefined> {
    const r = await this.post("me");
    const v = (await r.json().catch(() => ({}))) as { entry?: string; role?: Role; error?: string };
    if (r.ok && typeof v.entry === "string" && (v.role === "parent" || v.role === "child")) return { entry: v.entry, role: v.role };
    if (v.error === "not_signed_in") return undefined;
    throw new BrowserError(typeof v.error === "string" ? v.error : r.ok ? "bad_response" : "request_failed");
  }

  /** keys/leave: the server forgets the kept key. The key stays kept until deleteKey. */
  async leave(): Promise<void> {
    const r = await this.post("leave");
    if (r.ok) return;
    const v = (await r.json().catch(() => ({}))) as { error?: string };
    throw new BrowserError(typeof v.error === "string" ? v.error : "request_failed");
  }

  /**
   * 1.67: the first half of a QR for a phone to admit this browser as a child: the kept key, or a new non-extractable key kept pending, then this tab goes to the provider asking for the nonce of that key.
   * The page that is back from the provider calls finishRequest.
   */
  async startRequest(o: RedirectOptions): Promise<void> {
    checkRedirect(this.host(), o);
    if (!APP_ID.test(this.appId)) throw new BrowserError("app_id_invalid");
    const kept = await this.store.get();
    let pair: CryptoKeyPair;
    if (kept) {
      pair = kept.pair;
      await this.store.deletePending();
    } else {
      pair = await crypto.subtle.generateKey(EC, false, ["sign", "verify"]);
      await this.store.putPending(pair);
    }
    const id = b64u(randomBytes(16)), key = await this.rawPub(pair.publicKey);
    const nonce = b64u(await sha256(utf8("lbw1|" + id + "|" + key)));
    startRedirect(this.host(), this.pendingKey(), o, "request", nonce, { id, key, usesKept: kept !== undefined });
  }

  /**
   * The second half, on the page the provider returned to: the QR, or undefined when there is nothing to finish (no request started, or the person came back with Back).
   * The kept key is used when it was made for the token's account; for another account the old key leaves the server (its failure never stops this), is deleted, and a new key goes through the provider again (this tab leaves once more, and undefined is answered).
   */
  async finishRequest(): Promise<BrowserRequest | undefined> {
    const r = await this.returned<{ id: string; key: string; usesKept: boolean }>("request");
    if (!r) return undefined;
    try {
      const { rec } = r;
      const c = claims(r.token);
      if (!c || c.nonce !== rec.nonce || typeof c.sub !== "string" || c.sub === "") throw new BrowserError("token_invalid");
      const account = await accountOf(rec.provider, c.sub);
      const kept = await this.store.get();
      let pair: CryptoKeyPair;
      if (rec.usesKept) {
        if (!kept || await this.rawPub(kept.pair.publicKey) !== rec.key) throw new BrowserError("account_changed");
        if (kept.account !== account) {
          // 0.31.13 F10: signed while the old key is in hand, started before this tab navigates, never waited for
          const url = this.options.keysUrl + "leave";
          const keyHeader = await this.sign(kept, "POST", url, utf8("{}")).catch(() => undefined);
          await this.store.delete();
          await this.store.deletePending();
          if (keyHeader !== undefined) this.sendLeave(url, keyHeader);
          await this.startRequest({ provider: rec.provider, clientId: rec.clientId, redirectUri: rec.redirectUri });
          return undefined;
        }
        pair = kept.pair;
      } else {
        const pending = await this.store.getPending();
        if (!pending || await this.rawPub(pending.publicKey) !== rec.key) throw new BrowserError("no_key");
        pair = pending;
      }
      await this.store.put({ pair, account });
      await this.store.deletePending();
      const consent = await this.consent(pair, rec.key, rec.id);
      const qr = JOIN + this.appId + "#lbw1:" + rec.id + "." + rec.key + "." + rec.provider + "." + consent.exp + "." + consent.s + "." + r.token;
      return { id: rec.id, qr, svg: qrSvg(qr) };
    } catch (e) {
      await this.store.deletePending().catch(() => undefined);
      throw e;
    }
  }
}
