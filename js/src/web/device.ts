// A browser as a child (contract 1.57, docs/keyholes.md): one ECDSA P-256 key per account per browser profile, made non-extractable with WebCrypto.
// The identity token stays in the page and goes only into the QR; it is never sent to the product's server. Nothing is logged and errors carry codes only.
import { b64u, BrowserError, fromB64u, randomBytes, sha256, utf8 } from "./codec.js";
import type { KeyStore, StoredKey } from "./keystore.js";
import { qrSvg } from "./qr.js";
import { tokenChecker, type TokenRules } from "../identity.js";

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

export interface BrowserSignIn {
  provider: Provider;
  signIn: (nonce: string) => Promise<string>;
}

export interface BrowserDeviceOptions {
  /** The product's keys routes up to and including the slash (for example https://api.example.com/p/keys/); me() and leave() post to <keysUrl>me and <keysUrl>leave. */
  keysUrl: string;
  fetch?: typeof fetch;
  /** Client IDs accepted in recovery and code replies; fetch, when set, is for provider public keys only. */
  identity?: Pick<TokenRules, "audiences" | "fetch">;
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
  private readonly checkToken?: ReturnType<typeof tokenChecker>;
  constructor(readonly appId: string, private readonly store: KeyStore, private readonly options: BrowserDeviceOptions) {
    this.doFetch = options.fetch ?? ((input, init) => fetch(input, init));
    if (options.identity) this.checkToken = tokenChecker({ ...options.identity, expirySkewSeconds: 0 }, (code) => { throw new BrowserError(code); });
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

  async deleteKey(): Promise<void> { await this.store.delete(); }

  /** The value of the Login-Billing-Key header for a request to `url`, signed with the kept key exactly as docs/keyholes.md 11.8. */
  async header(method: string, url: string, body?: Uint8Array | string): Promise<string> {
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

  private async post(route: "me" | "leave" | "recovery" | "recover", body = "{}", kept?: StoredKey): Promise<Response> {
    const url = this.options.keysUrl + route;
    const keyHeader = kept ? await this.sign(kept, "POST", url, utf8(body)) : await this.header("POST", url, body);
    return this.doFetch(url, { redirect: "error", method: "POST", headers: { "content-type": "application/json", [KEY_HEADER]: keyHeader }, body });
  }

  private async checkedAccount(provider: Provider, token: string, nonce: string): Promise<string> {
    if (provider !== "google" && provider !== "apple") throw new BrowserError("provider_invalid");
    if (!this.checkToken) throw new BrowserError("identity_not_configured");
    return accountOf(provider, (await this.checkToken(provider, token, nonce)).sub);
  }

  private async requireKept(kept: StoredKey, pub: string): Promise<StoredKey> {
    const now = await this.store.get();
    if (!now || now.account !== kept.account || await this.rawPub(now.pair.publicKey) !== pub) throw new BrowserError("account_changed");
    return now;
  }

  private async recoveryResponse(r: Response): Promise<Entry & { parent?: unknown; parents?: unknown }> {
    const v = (await r.json().catch(() => ({}))) as { entry?: string; role?: Role; parent?: unknown; parents?: unknown; error?: string } | null;
    if (r.ok && typeof v?.entry === "string" && (v.role === "parent" || v.role === "child")) {
      return { entry: v.entry, role: v.role, parent: v.parent, parents: v.parents };
    }
    throw new BrowserError(typeof v?.error === "string" ? v.error : "request_failed");
  }

  /** Recover the same entry after verifying a fresh sign-in against the original key's local account binding. */
  async recoverParent(o: BrowserSignIn): Promise<Entry> {
    const kept = await this.store.get();
    if (!kept) throw new BrowserError("no_key");
    const pub = await this.rawPub(kept.pair.publicKey);
    const { entry, role, parent, parents } = await this.recoveryResponse(await this.post("recovery", "{}", kept));
    if (role === "parent") return { entry, role };
    let expected: { parents: string[] } | { parent: string | null };
    if (parents !== undefined) {
      if (!Array.isArray(parents) || !parents.every((p): p is string => typeof p === "string")) throw new BrowserError("request_failed");
      expected = parents.length > 1 ? { parents } : { parent: parents[0] ?? null };
    } else {
      if (parent !== null && typeof parent !== "string") throw new BrowserError("request_failed");
      expected = { parent };
    }
    const nonce = b64u(await sha256(utf8("lbk1-recover|" + b64u(randomBytes(16)))));
    if (await this.checkedAccount(o.provider, await o.signIn(nonce), nonce) !== kept.account) throw new BrowserError("other_account");
    const current = await this.requireKept(kept, pub);
    const confirmed = await this.recoveryResponse(await this.post("recover", JSON.stringify({ entry, ...expected }), current));
    return { entry: confirmed.entry, role: confirmed.role };
  }

  /** Answer a pasted replacement code with a sealed key-only return link after confirmation. */
  async answerCode(text: string, o: BrowserSignIn, confirm: (role: Role) => boolean | Promise<boolean>): Promise<string | undefined> {
    const code = await readReplacementCode(text);
    const kept = await this.store.get();
    if (!kept) throw new BrowserError("no_key");
    const provider = o.provider;
    const requestNonce = b64u(await sha256(utf8(["lbl2-code", code.id, code.dk, code.r].join("|"))));
    if (await this.checkedAccount(provider, code.t, requestNonce) !== kept.account) throw new BrowserError("other_account");
    if (!await confirm(code.r)) return undefined;
    const signer = await this.rawPub(kept.pair.publicKey);
    const nonce = b64u(await sha256(utf8("lbp2|" + code.id + "|" + b64u(await sha256(fromB64u(signer))))));
    const pt = await o.signIn(nonce);
    if (await this.checkedAccount(provider, pt, nonce) !== kept.account) throw new BrowserError("other_account");
    const current = await this.requireKept(kept, signer);
    const issued = Date.now();
    const statement = ["lbk1", "add", this.appId, code.dk, code.r, String(issued), signer].join("\n");
    const s = b64u(lowS(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, current.pair.privateKey, buf(utf8(statement))))));
    const reply = JSON.stringify({ v: 1, id: code.id, s: "none", pt, add: { key: code.dk, role: code.r, issued, signer, s } });
    const key = await crypto.subtle.importKey("raw", buf(code.key), "AES-GCM", false, ["encrypt"]);
    const iv = randomBytes(12);
    const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: buf(iv), additionalData: buf(utf8("lbl2|" + code.id + "|reply")) }, key, buf(utf8(reply))));
    const body = new Uint8Array(iv.length + sealed.length);
    body.set(iv);
    body.set(sealed, iv.length);
    return JOIN + code.w + "#lbr1:" + code.id + "." + b64u(body);
  }

  /** keys/me: the entry and role of the kept key, or undefined while it is not admitted (not_signed_in). Any other refusal is thrown with the server's code. */
  async me(): Promise<{ entry: string; role: Role } | undefined> {
    const r = await this.post("me");
    const v = (await r.json().catch(() => ({}))) as { entry?: string; role?: Role; error?: string };
    if (r.ok && typeof v.entry === "string" && (v.role === "parent" || v.role === "child")) return { entry: v.entry, role: v.role };
    if (v.error === "not_signed_in") return undefined;
    throw new BrowserError(typeof v.error === "string" ? v.error : "request_failed");
  }

  /** keys/leave: the server forgets the kept key. The key stays kept until deleteKey. */
  async leave(): Promise<void> {
    const r = await this.post("leave");
    if (r.ok) return;
    const v = (await r.json().catch(() => ({}))) as { error?: string };
    throw new BrowserError(typeof v.error === "string" ? v.error : "request_failed");
  }

  /**
   * A QR for a phone to admit this browser as a child. `signIn(nonce)` signs in with the provider asking for that nonce and returns the identity token.
   * The kept key is used when it was made for the token's account; for another account the old key leaves the server (its failure never stops this), is deleted, and a new key signs in again.
   */
  async makeRequest(o: BrowserSignIn): Promise<BrowserRequest> {
    if (o.provider !== "google" && o.provider !== "apple") throw new BrowserError("provider_invalid");
    if (!APP_ID.test(this.appId)) throw new BrowserError("app_id_invalid");
    const kept = await this.store.get();
    const attempt = async (pair: CryptoKeyPair) => {
      const id = b64u(randomBytes(16)), key = await this.rawPub(pair.publicKey);
      const nonce = b64u(await sha256(utf8("lbw1|" + id + "|" + key)));
      const token = await o.signIn(nonce);
      const c = claims(token);
      if (!c || c.nonce !== nonce || typeof c.sub !== "string" || c.sub === "") throw new BrowserError("token_invalid");
      return { id, key, token, account: await accountOf(o.provider, c.sub) };
    };
    let pair = kept?.pair ?? (await crypto.subtle.generateKey(EC, false, ["sign", "verify"]));
    let a = await attempt(pair);
    if (kept && kept.account !== a.account) {
      await this.leave().catch(() => undefined);
      await this.store.delete();
      pair = await crypto.subtle.generateKey(EC, false, ["sign", "verify"]);
      a = await attempt(pair);
    }
    await this.store.put({ pair, account: a.account });
    const c = await this.consent(pair, a.key, a.id);
    const qr = JOIN + this.appId + "#lbw1:" + a.id + "." + a.key + "." + o.provider + "." + c.exp + "." + c.s + "." + a.token;
    return { id: a.id, qr, svg: qrSvg(qr) };
  }
}


// No LAN addresses are used by a browser. Read only the fields the return link and add need.
async function readReplacementCode(text: string) {
  try {
    if (!text.startsWith(JOIN) || text.length > 16_384) throw new BrowserError("qr_invalid");
    const [app, fragment, extra] = text.slice(JOIN.length).split("#");
    if (extra !== undefined || !app || !APP_ID.test(app) || !fragment?.startsWith("lbc1:")) throw new BrowserError("qr_invalid");
    const encoded = fragment.slice(5);
    const raw = fromB64u(encoded);
    if (b64u(raw) !== encoded) throw new BrowserError("qr_invalid");
    const { v, id, k, t, dk, r, w } = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw)) as Record<string, unknown>;
    if (v !== 1 || typeof id !== "string" || typeof k !== "string" || typeof t !== "string" || typeof dk !== "string" ||
        (r !== "child" && r !== "parent") || typeof w !== "string" || !APP_ID.test(w)) throw new BrowserError("qr_invalid");
    const idBytes = fromB64u(id), key = fromB64u(k), point = fromB64u(dk);
    if (idBytes.length !== 16 || b64u(idBytes) !== id || key.length !== 16 || b64u(key) !== k ||
        point.length !== 65 || point[0] !== 4 || b64u(point) !== dk) throw new BrowserError("qr_invalid");
    await crypto.subtle.importKey("raw", buf(point), EC, false, ["verify"]);
    return { id, key, t, dk, r: r as Role, w };
  } catch { throw new BrowserError("qr_invalid"); }
}
