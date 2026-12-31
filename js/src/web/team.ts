// The team model in a browser (docs/team.md, contract 1.64 section 12): TeamDevice (the calls of one membership), InvitePage (the rotating join QR), the lbt1 / lbi1 link parsers and the team key stores.
// WebCrypto and plain JS only. The recovery key R lives only while an add is signed (its scalar is zeroed at once), the data keys only in memory until wipe(). Nothing is logged and errors carry codes only.
import { b64u, BrowserError, fromB64u, randomBytes, sha256, utf8 } from "./codec.js";
import { buf, checkBaseUrl, claims, EC, isLowS, JOIN, KEY_HEADER, lowS, rawPub, signedHeader, type Provider } from "./device.js";
import { runIdb } from "./keystore.js";
import { qrSvg } from "./qr.js";
import { browserHost, checkRedirect, startRedirect, takeRedirect, type Pending, type RedirectHost, type RedirectOptions } from "./signin.js";

export type TeamRole = "representative" | "administrator" | "member";
/** A password, or a provider with the callback that signs in asking for the nonce and returns the identity token. */
export type TeamProof = string | { provider: Provider; signIn: (nonce: string) => Promise<string> };
/** A signed until statement (12.5), or the migration's date (12.9: the operator's statement, `source: "migration"`, no signature). */
export interface UntilStatement { until: number; issued: number; signer: string; s: string; source?: "migration" }
/** `members` (12.9) is answered to the representative and administrators only: each member's id, role and whether it has claimed its place. */
export interface TeamMe { team: string; entry: string; role: TeamRole; until: UntilStatement | null; writableUntil: number | null; writable: boolean; representativeKeys: string[]; members?: { member: string; role: TeamRole; claimed: boolean }[] }

/** What finishRedirect completed: the same answer as the single-call method, with the flow's name. */
export type TeamRedirectResult =
  | { op: "create" | "join" | "claim"; team: string; entry: string; role: TeamRole }
  | { op: "recover" | "cancel" | "rekey"; team: string; entry: string };

/** The record a start* keeps in sessionStorage across the trip: ids, the name hash and v only (no name, no password, no token). */
type Flow =
  | { op: "create" | "join" | "claim"; team: string; q?: string; nameHash: string; n: string; v: string; key: string }
  | { op: "recover"; team: string; nameHash: string; field: "q" | "replacement"; reference: string; v: string; removeOthers: boolean; key: string }
  | { op: "cancel" | "rekey"; team: string; n: string; v: string; key: string };

const ITERATIONS = 600000;
const PENDING = "pending";
const WHITESPACE = /[\t-\r \u0085   - \u2028\u2029  　]+/g;
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

// The bytes of a key or a scalar go to WebCrypto as they are (no copy), so that zeroing them afterwards zeroes what the caller holds.
const bs = (b: Uint8Array): Uint8Array<ArrayBuffer> => b as Uint8Array<ArrayBuffer>;
const cat = (...parts: Uint8Array[]): Uint8Array => { const o = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let i = 0; for (const p of parts) { o.set(p, i); i += p.length; } return o; };
/** The bytes of a canonical b64u text (re-encoding gives the same text) of the given length, else undefined. */
function canon(text: unknown, length: number): Uint8Array | undefined {
  if (typeof text !== "string") return undefined;
  try { const b = fromB64u(text); return b.length === length && b64u(b) === text ? b : undefined; } catch { return undefined; }
}

// ---- names, passwords, keys

/** docs/team.md: NFKC, white-space runs to one space, trimmed, no control character, ASCII A-Z lower-cased, 1 to 32 code points; undefined when refused. */
export function normName(name: string): string | undefined {
  const s = name.normalize("NFKC").replace(WHITESPACE, " ").replace(/^ | $/g, "");
  if (CONTROL.test(s)) return undefined;
  const t = s.replace(/[A-Z]/g, (c) => c.toLowerCase());
  const n = [...t].length;
  return n >= 1 && n <= 32 ? t : undefined;
}

export const nameHashOf = async (appId: string, team: string, norm: string): Promise<string> => b64u(await sha256(utf8("lbt1/name|" + appId + "|" + team + "|" + norm)));
export const deviceLabel = async (appId: string, team: string, entry: string): Promise<string> => [...(await sha256(utf8("lbt1:" + appId + ":" + team + ":" + entry)))].map((x) => x.toString(16).padStart(2, "0")).join("");
export const tokenNonce = async (op: string, q: string, D: string): Promise<string> => b64u(await sha256(utf8("lbt1|" + op + "|" + q + "|" + D)));
export const addText = (appId: string, key: string, issued: number, signer: string): string => ["lbk1", "add", appId, key, "child", String(issued), signer].join("\n");
export const untilText = (appId: string, team: string, until: number, issued: number, signer: string): string => ["lbk1", "until", appId, team, String(until), String(issued), signer].join("\n");

/** The password path: M by PBKDF2, then Kenc and Kauth. The caller zeroes both. */
export async function deriveKeys(password: string, appId: string, team: string, nameHash: string, v: string): Promise<{ kenc: Uint8Array; kauth: Uint8Array }> {
  const base = await crypto.subtle.importKey("raw", buf(utf8(password.normalize("NFKC"))), "PBKDF2", false, ["deriveBits"]);
  const m = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: buf(utf8("lbt1/pw|" + appId + "|" + team + "|" + nameHash + "|" + v)), iterations: ITERATIONS }, base, 256));
  try { return { kenc: await sha256(cat(utf8("lbt1/enc|"), m)), kauth: await sha256(cat(utf8("lbt1/auth|"), m)) }; } finally { m.fill(0); }
}

export const providerKenc = (appId: string, v: string, provider: string, sub: string): Promise<Uint8Array> => sha256(utf8("lbt1/k|" + appId + "|" + v + "|" + provider + ":" + sub));

const aesKey = (key: Uint8Array): Promise<CryptoKey> => crypto.subtle.importKey("raw", bs(key), "AES-GCM", false, ["encrypt", "decrypt"]);

/** nonce(12) ‖ AES-256-GCM ciphertext ‖ tag(16): the R blob, the window blob and (after the header) the data record. */
export async function gcmSeal(key: Uint8Array, aad: string, plain: Uint8Array, nonce: Uint8Array = randomBytes(12)): Promise<Uint8Array> {
  return cat(nonce, new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: bs(nonce), additionalData: buf(utf8(aad)) }, await aesKey(key), bs(plain))));
}

export async function gcmOpen(key: Uint8Array, aad: string, blob: Uint8Array): Promise<Uint8Array> {
  if (blob.length < 28) throw new BrowserError("blob_invalid");
  try { return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf(blob.subarray(0, 12)), additionalData: buf(utf8(aad)) }, await aesKey(key), buf(blob.subarray(12)))); } catch { throw new BrowserError("blob_invalid"); }
}

const rAad = (appId: string, team: string, rpub: string): string => "lbt1/r|" + appId + "|" + team + "|" + rpub;

/** R's 32-byte scalar wrapped under Kenc (the 60-byte rblob, b64u). */
export async function wrapR(kenc: Uint8Array, appId: string, team: string, rpub: string, scalar: Uint8Array, nonce?: Uint8Array): Promise<string> { return b64u(await gcmSeal(kenc, rAad(appId, team, rpub), scalar, nonce)); }

/** The add of docs/keyholes.md for `key` signed by R: R is imported for this one signature only, never extractable. */
export async function signAdd(appId: string, scalar: Uint8Array, rpub: string, key: string, issued: number): Promise<{ key: string; role: "child"; issued: number; signer: string; s: string }> {
  const p = fromB64u(rpub);
  const r = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", d: b64u(scalar), x: b64u(p.subarray(1, 33)), y: b64u(p.subarray(33)), ext: false }, EC, false, ["sign"]);
  const s = lowS(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, r, buf(utf8(addText(appId, key, issued, rpub))))));
  return { key, role: "child", issued, signer: rpub, s: b64u(s) };
}

/** A fresh R: wrapped under kenc, its add for `key` signed, the scalar zeroed. */
async function newSecret(appId: string, team: string, kenc: Uint8Array, key: string, at: number) {
  const pair = await crypto.subtle.generateKey(EC, true, ["sign", "verify"]);
  const scalar = fromB64u((await crypto.subtle.exportKey("jwk", pair.privateKey)).d!);
  try {
    const rpub = await rawPub(pair.publicKey);
    return { rblob: await wrapR(kenc, appId, team, rpub, scalar), add: await signAdd(appId, scalar, rpub, key, at) };
  } finally { scalar.fill(0); }
}

/** The recovered R: opened from the blob, one add for `key` signed, then `more` may use R (as a signing pair) before the scalar is zeroed. */
async function withOpenedR<T>(appId: string, team: string, kenc: Uint8Array, rpub: string, rblob: Uint8Array, key: string, at: number, then: (add: Awaited<ReturnType<typeof signAdd>>, r: () => Promise<CryptoKeyPair>) => Promise<T>): Promise<T> {
  const scalar = await gcmOpen(kenc, rAad(appId, team, rpub), rblob);
  try {
    const p = fromB64u(rpub);
    return await then(await signAdd(appId, scalar, rpub, key, at), async () => ({
      privateKey: await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", d: b64u(scalar), x: b64u(p.subarray(1, 33)), y: b64u(p.subarray(33)), ext: false }, EC, false, ["sign"]),
      publicKey: await crypto.subtle.importKey("raw", buf(p), EC, true, ["verify"]),
    }));
  } finally { scalar.fill(0); }
}

// ---- the data record (lbd1) and the until statement

const dataAad = (appId: string, team: string, n: number, context: string): string => "lbt1/data|" + appId + "|" + team + "|" + n + "|" + context;

export async function sealRecord(appId: string, team: string, n: number, dk: Uint8Array, context: string, plain: Uint8Array, nonce?: Uint8Array): Promise<string> {
  const head = new Uint8Array(8);
  head.set(utf8("lbd1"));
  new DataView(head.buffer).setUint32(4, n);
  return b64u(cat(head, await gcmSeal(dk, dataAad(appId, team, n, context), plain, nonce)));
}

/** The version a record names, or undefined when it is no lbd1 record. */
export function recordVersion(record: string): number | undefined {
  try {
    const b = fromB64u(record);
    return b.length >= 36 && b64u(b) === record && new TextDecoder().decode(b.subarray(0, 4)) === "lbd1" ? new DataView(b.buffer, b.byteOffset).getUint32(4) : undefined;
  } catch { return undefined; }
}

export async function openRecord(appId: string, team: string, dk: Uint8Array, context: string, record: string): Promise<Uint8Array> {
  const n = recordVersion(record);
  if (n === undefined) throw new BrowserError("record_invalid");
  return gcmOpen(dk, dataAad(appId, team, n, context), fromB64u(record).subarray(8));
}

/** The until statement of team/me: the signer is one of the representative's keys, the text is rebuilt, the signature is canonical with a low s and verifies under the signer. */
export async function verifyUntilStatement(appId: string, team: string, st: UntilStatement | null | undefined, representativeKeys: readonly string[]): Promise<boolean> {
  if (st?.source === "migration") return Number.isSafeInteger(st.until); // 12.9: the operator's statement, the same trust as the keyholes
  if (!st || !Number.isSafeInteger(st.until) || !Number.isSafeInteger(st.issued) || !representativeKeys.includes(st.signer)) return false;
  const signer = canon(st.signer, 65), sig = canon(st.s, 64);
  if (!signer || !sig || !isLowS(sig)) return false;
  try {
    const key = await crypto.subtle.importKey("raw", buf(signer), EC, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, buf(sig), buf(utf8(untilText(appId, team, st.until, st.issued, st.signer))));
  } catch { return false; }
}

// ---- links

function tail(text: string, tag: string): string | undefined {
  const i = text.lastIndexOf("#" + tag + ":");
  return i >= 0 ? text.slice(i + tag.length + 2) : text.startsWith(tag + ":") ? text.slice(tag.length + 1) : undefined;
}
function pair(text: string | undefined): [string, string] | undefined {
  const f = text?.split(".");
  return f && f.length === 2 && canon(f[0], 16) && canon(f[1], 16) ? [f[0]!, f[1]!] : undefined;
}

/** The invite URL's fragment lbi1:<team>.<secret> (docs/team.md); undefined when it is not exactly that. */
export function parseInvite(text: string): { team: string; secret: string } | undefined {
  const p = pair(tail(text, "lbi1"));
  return p && { team: p[0], secret: p[1] };
}

/** The team QR's fragment lbt1:<team>.<q>; undefined when it is not exactly that. */
export function parseTeamLink(text: string): { team: string; q: string } | undefined {
  const p = pair(tail(text, "lbt1"));
  return p && { team: p[0], q: p[1] };
}

/** The self-only device-add link's fragment lbs1:<team>.<replacement> (12.3); undefined when it is not exactly that. */
export function parseSelfDeviceLink(text: string): { team: string; replacement: string } | undefined {
  const p = pair(tail(text, "lbs1"));
  return p && { team: p[0], replacement: p[1] };
}

const recoveryLink = (link: string): { team: string; field: "q" | "replacement"; reference: string } => {
  const own = parseSelfDeviceLink(link);
  if (own) return { team: own.team, field: "replacement", reference: own.replacement };
  const l = parseTeamLink(link);
  if (!l) throw new BrowserError("link_invalid");
  return { team: l.team, field: "q", reference: l.q };
};

// ---- the keys a device holds

/** One membership's device key D, public ids and the name hash (a hash, never the name). `entry` is empty while the key is pending. */
export interface StoredTeamKey { pair: CryptoKeyPair; team: string; entry: string; nameHash: string }

export interface TeamKeyStore {
  get(label: string): Promise<StoredTeamKey | undefined>;
  put(label: string, key: StoredTeamKey): Promise<void>;
  delete(label: string): Promise<void>;
  /** The labels the team's adopted keys are really stored under, never the pending one; read in one transaction (contract 1.79). */
  labels(team: string): Promise<string[]>;
  /** The adopted (not pending) key of a team. */
  find(team: string): Promise<StoredTeamKey | undefined>;
}

const adopted = (v: StoredTeamKey | undefined, team?: string): StoredTeamKey | undefined =>
  v && typeof v.team === "string" && typeof v.entry === "string" && typeof v.nameHash === "string" && v.pair?.privateKey && v.pair.publicKey && (team === undefined || (v.team === team && v.entry !== "")) ? v : undefined;

/** For tests and for a page that must not keep anything across a reload. */
export class MemoryTeamKeyStore implements TeamKeyStore {
  readonly kept = new Map<string, StoredTeamKey>();
  async get(label: string) { return this.kept.get(label); }
  async put(label: string, key: StoredTeamKey) { this.kept.set(label, key); }
  async delete(label: string) { this.kept.delete(label); }
  async labels(team: string) { return [...this.kept].filter(([k, v]) => k !== PENDING && adopted(v, team)).map(([k]) => k); }
  async find(team: string) { return [...this.kept.values()].find((v) => adopted(v, team)); }
}

/** The page origin's IndexedDB, database "login-billing-team:<appId>", one record per label; a CryptoKey is stored as it is, so D stays non-extractable. */
export class IndexedDbTeamKeyStore implements TeamKeyStore {
  private readonly name: string;
  constructor(appId: string) { this.name = "login-billing-team:" + appId; }

  async get(label: string) { return adopted(await runIdb<StoredTeamKey | undefined>(this.name, "readonly", (s) => s.get(label))); }
  async put(label: string, key: StoredTeamKey) { await runIdb(this.name, "readwrite", (s) => s.put(key, label)); }
  async delete(label: string) { await runIdb(this.name, "readwrite", (s) => s.delete(label)); }
  async labels(team: string) {
    let keys: IDBRequest<IDBValidKey[]> | undefined;
    const values = await runIdb<StoredTeamKey[]>(this.name, "readonly", (s) => { keys = s.getAllKeys(); return s.getAll(); });
    // both requests are of one transaction and in key order, so the two lists line up
    return (keys!.result as string[]).filter((k, i) => k !== PENDING && adopted(values[i], team));
  }
  async find(team: string) { return (await runIdb<StoredTeamKey[]>(this.name, "readonly", (s) => s.getAll())).find((v) => adopted(v, team)); }
}

// ---- TeamDevice

export interface TeamDeviceOptions {
  /** The product's team routes up to and including the slash (for example https://api.example.com/p/team/). */
  teamUrl: string;
  /** The product's keys routes (docs/keyholes.md), up to and including the slash: recovery posts keys/accept there. */
  keysUrl: string;
  fetch?: typeof fetch;
  /** 1.67: the page's sessionStorage, location and address bar for the same-tab provider redirect; the browser's own when not given. */
  redirect?: RedirectHost;
}

function checkProof(p: TeamProof): void {
  if (typeof p === "string" ? [...p.normalize("NFKC")].length < 8 : p.provider !== "google" && p.provider !== "apple") throw new BrowserError(typeof p === "string" ? "password_too_short" : "provider_invalid");
}

/** The kind, Kenc and what the server gets as proof: kauth for a password, the identity token for a provider (its sub read without a check, the server checks). */
async function prove(proof: TeamProof, appId: string, team: string, nameHash: string, v: string, nonce: string) {
  if (typeof proof === "string") {
    const { kenc, kauth } = await deriveKeys(proof, appId, team, nameHash, v);
    const kauthText = b64u(kauth);
    kauth.fill(0);
    return { kind: "password" as const, kenc, secret: { kauth: kauthText } as Record<string, string> };
  }
  return fromToken(proof.provider, await proof.signIn(nonce), appId, v);
}

/** The provider proof from an identity token (its sub read without a check, the server checks). */
async function fromToken(provider: Provider, token: string, appId: string, v: string) {
  const sub = claims(token)?.sub;
  if (typeof sub !== "string" || sub === "") throw new BrowserError("token_invalid");
  return { kind: provider, kenc: await providerKenc(appId, v, provider, sub), secret: { token } as Record<string, string> };
}
type Proved = Awaited<ReturnType<typeof prove>>;
type Adopt = (entry: string) => Promise<void>;

/** Tries every deletion, then throws the first error. */
async function every(work: Promise<void>[]): Promise<void> {
  const failed = (await Promise.allSettled(work)).find((r) => r.status === "rejected");
  if (failed) throw failed.reason;
}

export class TeamDevice {
  private readonly doFetch: typeof fetch;
  private readonly dk = new Map<string, Map<number, Uint8Array>>();
  private wipedAll = 0;
  private readonly wipedTeam = new Map<string, number>();
  private offsetMs = 0;
  constructor(readonly appId: string, private readonly store: TeamKeyStore, private readonly options: TeamDeviceOptions) {
    checkBaseUrl(options.teamUrl); checkBaseUrl(options.keysUrl);
    this.doFetch = options.fetch ?? ((input, init) => fetch(input, init));
  }

  /** One signed POST; `n` is the request nonce when something else committed to it first. A refusal throws the server's code. */
  private async post(url: string, key: CryptoKeyPair, body: object, n?: string): Promise<Record<string, unknown>> {
    const text = JSON.stringify(body);
    let r: Response;
    try { r = await this.doFetch(url, { redirect: "error", method: "POST", headers: { "content-type": "application/json", [KEY_HEADER]: await signedHeader(this.appId, key, "POST", url, utf8(text), n, this.offsetMs) }, body: text }); } catch { throw new BrowserError("request_failed"); }
    const v = (await r.json().catch(() => ({}))) as Record<string, unknown>;
    if (!r.ok) throw new BrowserError(typeof v.error === "string" ? v.error : "request_failed");
    return v;
  }

  /**
   * 0.27.2 (12.3): for a product's own route that it checks with teams.verify: the Login-Billing-Key value of this membership's device key for a request of `method` to `url` with `body`, signed now with the clock
   * offset kept from `useServerTime`. undefined for another origin than the team routes', and while the browser holds no key of `team`. The header is single-use: sign each request again.
   */
  async header(team: string, method: string, url: string, body?: Uint8Array | string): Promise<string | undefined> {
    const m = await this.store.find(team);
    let same = false;
    try { same = new URL(url).origin === new URL(this.options.teamUrl).origin; } catch { /* not a URL: no header */ }
    if (!m || !same) return undefined;
    return signedHeader(this.appId, m.pair, method, url, typeof body === "string" ? utf8(body) : (body ?? new Uint8Array()), undefined, this.offsetMs);
  }

  /** For a product that signs its own calls with `header`: when its own call is refused with 401 time_off, give the answer's "now" (the server's ms); every later header and call uses that clock. Then sign the call again with a new header, once. */
  useServerTime(nowMs: number): void { this.offsetMs = nowMs - Date.now(); }

  private async member(team: string): Promise<StoredTeamKey> {
    const m = await this.store.find(team);
    if (!m) throw new BrowserError("not_member");
    return m;
  }

  private async call(team: string, route: string, body: object = {}): Promise<Record<string, unknown>> {
    return this.post(this.options.teamUrl + route, (await this.member(team)).pair, body);
  }

  /** One key per team (contract 1.79): the new key is stored first, then the team's older keys go. A failure there leaves the entry standing, and forget deletes what is left. */
  private async adopt(pair: CryptoKeyPair, team: string, entry: string, nameHash: string): Promise<void> {
    const label = await deviceLabel(this.appId, team, entry);
    await this.store.put(label, { pair, team, entry, nameHash });
    try { await every((await this.store.labels(team)).filter((l) => l !== label).map((l) => this.store.delete(l))); } catch { /* the next forget */ }
  }

  /** A new D is held in the pending slot while the call runs, adopted under its label from the answer, and gone again when anything fails. */
  private async withPending<T>(team: string, nameHash: string, f: (pair: CryptoKeyPair, key: string, adopt: (entry: string) => Promise<void>) => Promise<T>): Promise<T> {
    const pair = await crypto.subtle.generateKey(EC, false, ["sign", "verify"]);
    await this.store.put(PENDING, { pair, team, entry: "", nameHash });
    try {
      return await f(pair, await rawPub(pair.publicKey), (entry) => this.adopt(pair, team, entry, nameHash));
    } finally {
      // neither a finished entry nor the failure that ended one is replaced by this
      await this.store.delete(PENDING).catch(() => undefined);
    }
  }

  private async checked(name: string, proof: TeamProof): Promise<string> {
    const norm = await this.checkedName(name);
    checkProof(proof);
    return norm;
  }

  private async checkedName(name: string): Promise<string> {
    const norm = normName(name);
    if (norm === undefined) throw new BrowserError("name_invalid");
    return norm;
  }

  /** create (q undefined) and join: the team id is chosen here for a create, the server's `team` answer must be the same. */
  private async enter(op: "create" | "join" | "claim", team: string, q: string | undefined, name: string, proof: TeamProof): Promise<{ team: string; entry: string; role: TeamRole }> {
    const nameHash = await nameHashOf(this.appId, team, await this.checked(name, proof));
    return this.withPending(team, nameHash, async (pair, key, adopt) => {
      const n = b64u(randomBytes(16)), v = b64u(randomBytes(32));
      return this.submitEnter(pair, key, adopt, op, team, q, nameHash, n, v, await prove(proof, this.appId, team, nameHash, v, await tokenNonce(op, q ?? n, key)));
    });
  }

  private async submitEnter(pair: CryptoKeyPair, key: string, adopt: Adopt, op: "create" | "join" | "claim", team: string, q: string | undefined, nameHash: string, n: string, v: string, p: Proved): Promise<{ team: string; entry: string; role: TeamRole }> {
    try {
      const { add, rblob } = await newSecret(this.appId, team, p.kenc, key, Date.now() + this.offsetMs);
      const a = await this.post(this.options.teamUrl + op, pair, { team, ...(q ? (op === "claim" ? { ticket: q } : { q }) : {}), add, nameHash, kind: p.kind, v, ...p.secret, rblob }, n);
      if (a.team !== team || typeof a.entry !== "string" || typeof a.role !== "string") throw new BrowserError("bad_response");
      await adopt(a.entry);
      return { team, entry: a.entry, role: a.role as TeamRole };
    } finally { p.kenc.fill(0); }
  }

  /** A new team; the creator is its representative. */
  create(name: string, proof: TeamProof) { return this.enter("create", b64u(randomBytes(16)), undefined, name, proof); }

  /**
   * 12.9 (0.27.2): a member of a migrated team takes its pre-registered place. `ticket` is what the product's server gave this app after its own check of the person's old login (teams.claimTicket);
   * `name` is the user name registered at the migration; `proof` sets the password or the provider as at join. Answers the team, the member's entry (the id the migration gave) and its role.
   */
  claim(team: string, ticket: string, name: string, proof: TeamProof) {
    if (!canon(team, 16) || !canon(ticket, 16)) throw new BrowserError("link_invalid");
    return this.enter("claim", team, ticket, name, proof);
  }

  /** Joins by the lbt1 link (the invite page's QR). */
  async join(link: string, name: string, proof: TeamProof) {
    const l = parseTeamLink(link);
    if (!l) throw new BrowserError("link_invalid");
    return this.enter("join", l.team, l.q, name, proof);
  }

  /** recover/begin, recover, then R opened from the blob signs the add of a fresh D, keys/accept is called by D, and R is wiped. */
  /**
   * A new device of an existing member. 12.3 (0.27.1): with `removeOthers` R also signs keys/others before it is wiped (a lost device): the server holds it for recoveryHoldHours
   * after this recovery, an older device can cancel it, and the device recovered here stays. The device is in already when keys/others is refused, so that refusal is thrown after the recovery stands.
   * `link` is the team QR's lbt1 link, or (1.77) the member's own lbs1 link from a surviving device.
   */
  async recover(link: string, name: string, proof: TeamProof, removeOthers = false): Promise<{ team: string; entry: string }> {
    const { team, field, reference } = recoveryLink(link);
    return this.recoverWith(team, name, proof, removeOthers, async () => [field, reference]);
  }

  /** From a surviving device: a replacement reference for this device's own membership, bound to `key` when given; without it the product makes the lbs1 link of it (12.3, 1.77). */
  async authorizeReplacement(team: string, key?: string): Promise<string> {
    const { replacement } = await this.call(team, "recover/authorize", { team, key });
    if (typeof replacement !== "string" || !canon(replacement, 16)) throw new BrowserError("bad_response");
    return replacement;
  }

  /** On the replacement: exchange the pending public key for the surviving device's reference, then prove the existing membership. */
  async recoverSponsored(team: string, name: string, proof: TeamProof, authorize: (key: string) => Promise<string>, removeOthers = false) {
    if (!canon(team, 16)) throw new BrowserError("link_invalid");
    return this.recoverWith(team, name, proof, removeOthers, async (key) => {
      const reference = await authorize(key);
      if (!canon(reference, 16)) throw new BrowserError("replacement_invalid");
      return ["replacement", reference];
    });
  }

  private async recoverWith(team: string, name: string, proof: TeamProof, removeOthers: boolean,
      authorize: (key: string) => Promise<["q" | "replacement", string]>): Promise<{ team: string; entry: string }> {
    const nameHash = await nameHashOf(this.appId, team, await this.checked(name, proof));
    return this.withPending(team, nameHash, async (pair, key, adopt) => {
      const [field, reference] = await authorize(key);
      const body = { team, [field]: reference, nameHash };
      const url = this.options.teamUrl;
      const b = await this.post(url + "recover/begin", pair, body);
      if (!canon(b.v, 32) || b.kind !== (typeof proof === "string" ? "password" : proof.provider)) throw new BrowserError("recover_failed");
      return this.submitRecover(pair, key, adopt, team, body, removeOthers, await prove(proof, this.appId, team, nameHash, b.v as string, await tokenNonce("recover", reference, key)));
    });
  }

  private async submitRecover(pair: CryptoKeyPair, key: string, adopt: Adopt, team: string, body: object, removeOthers: boolean, p: Proved): Promise<{ team: string; entry: string }> {
    try {
      const a = await this.post(this.options.teamUrl + "recover", pair, { ...body, ...p.secret });
      const { entry, rpub } = a, rblob = canon(a.rblob, 60);
      if (typeof entry !== "string" || !canon(rpub, 65) || !rblob) throw new BrowserError("bad_response");
      await withOpenedR(this.appId, team, p.kenc, rpub as string, rblob, key, Date.now() + this.offsetMs, async (add, r) => {
        const accepted = await this.post(this.options.keysUrl + "accept", pair, { add });
        if (accepted.entry !== entry) throw new BrowserError("bad_response");
        await adopt(entry);
        if (removeOthers) await this.post(this.options.keysUrl + "others", await r(), {});
      });
      return { team, entry };
    } finally { p.kenc.fill(0); }
  }

  /** cancel-recovery and rekey: a new R and a new v, the secret record replaced; the request is signed by this device's own D. */
  private async reKey(op: "cancel" | "rekey", route: string, team: string, proof: TeamProof): Promise<{ entry: string }> {
    checkProof(proof);
    const m = await this.member(team), key = await rawPub(m.pair.publicKey);
    const n = b64u(randomBytes(16)), v = b64u(randomBytes(32));
    return this.submitReKey(route, key, m.pair, team, n, v, await prove(proof, this.appId, team, m.nameHash, v, await tokenNonce(op, n, key)));
  }

  private async submitReKey(route: string, key: string, pair: CryptoKeyPair, team: string, n: string, v: string, p: Proved): Promise<{ entry: string }> {
    try {
      const { add, rblob } = await newSecret(this.appId, team, p.kenc, key, Date.now() + this.offsetMs);
      const a = await this.post(this.options.teamUrl + route, pair, { add, kind: p.kind, v, ...p.secret, rblob }, n);
      if (typeof a.entry !== "string") throw new BrowserError("bad_response");
      return { entry: a.entry };
    } finally { p.kenc.fill(0); }
  }

  cancelRecovery(team: string, proof: TeamProof) { return this.reKey("cancel", "cancel-recovery", team, proof); }
  rekey(team: string, proof: TeamProof) { return this.reKey("rekey", "rekey", team, proof); }

  // ---- 1.67: the same-tab provider redirect (no popup). A start* leaves the page for the provider; finishRedirect runs on the page it returns to and completes the same call as the single-call method. Password proofs keep the single-call methods.

  private host(): RedirectHost { return this.options.redirect ?? browserHost(); }
  private pendingKey(): string { return "login-billing:team-web:" + this.appId; }

  /** A new D held in the pending slot across the trip, the flow's record kept, this tab sent to the provider; a failure before it leaves drops the pending D. */
  private async leaveFor<X extends object>(o: RedirectOptions, nonce: string, flow: X, pending: boolean): Promise<void> {
    try { startRedirect(this.host(), this.pendingKey(), o, "team", nonce, flow); } catch (e) { if (pending) await this.store.delete(PENDING); throw e; }
  }

  private async startEnter(op: "create" | "join" | "claim", team: string, q: string | undefined, name: string, o: RedirectOptions): Promise<void> {
    checkRedirect(this.host(), o);
    const nameHash = await nameHashOf(this.appId, team, await this.checkedName(name));
    const pair = await crypto.subtle.generateKey(EC, false, ["sign", "verify"]);
    await this.store.put(PENDING, { pair, team, entry: "", nameHash });
    const key = await rawPub(pair.publicKey), n = b64u(randomBytes(16)), v = b64u(randomBytes(32));
    await this.leaveFor(o, await tokenNonce(op, q ?? n, key), { op, team, q, nameHash, n, v, key }, true);
  }

  startCreate(name: string, o: RedirectOptions) { return this.startEnter("create", b64u(randomBytes(16)), undefined, name, o); }

  async startClaim(team: string, ticket: string, name: string, o: RedirectOptions) {
    if (!canon(team, 16) || !canon(ticket, 16)) throw new BrowserError("link_invalid");
    return this.startEnter("claim", team, ticket, name, o);
  }

  async startJoin(link: string, name: string, o: RedirectOptions) {
    const l = parseTeamLink(link);
    if (!l) throw new BrowserError("link_invalid");
    return this.startEnter("join", l.team, l.q, name, o);
  }

  async startRecover(link: string, name: string, o: RedirectOptions, removeOthers = false) {
    const { team, field, reference } = recoveryLink(link);
    return this.startRecoverWith(team, name, o, removeOthers, async () => [field, reference]);
  }

  async startRecoverSponsored(team: string, name: string, o: RedirectOptions, authorize: (key: string) => Promise<string>, removeOthers = false) {
    if (!canon(team, 16)) throw new BrowserError("link_invalid");
    return this.startRecoverWith(team, name, o, removeOthers, async (key) => {
      const reference = await authorize(key);
      if (!canon(reference, 16)) throw new BrowserError("replacement_invalid");
      return ["replacement", reference];
    });
  }

  /** recover/authorize and recover/begin happen before the trip (the provider's nonce names the reference and D); the proof and recover after it. */
  private async startRecoverWith(team: string, name: string, o: RedirectOptions, removeOthers: boolean, authorize: (key: string) => Promise<["q" | "replacement", string]>): Promise<void> {
    checkRedirect(this.host(), o);
    const nameHash = await nameHashOf(this.appId, team, await this.checkedName(name));
    const pair = await crypto.subtle.generateKey(EC, false, ["sign", "verify"]);
    await this.store.put(PENDING, { pair, team, entry: "", nameHash });
    try {
      const key = await rawPub(pair.publicKey);
      const [field, reference] = await authorize(key);
      const b = await this.post(this.options.teamUrl + "recover/begin", pair, { team, [field]: reference, nameHash });
      if (!canon(b.v, 32) || b.kind !== o.provider) throw new BrowserError("recover_failed");
      await this.leaveFor(o, await tokenNonce("recover", reference, key), { op: "recover", team, nameHash, field, reference, v: b.v, removeOthers, key }, true);
    } catch (e) { await this.store.delete(PENDING); throw e; }
  }

  private async startReKey(op: "cancel" | "rekey", team: string, o: RedirectOptions): Promise<void> {
    checkRedirect(this.host(), o);
    const m = await this.member(team), key = await rawPub(m.pair.publicKey);
    const n = b64u(randomBytes(16)), v = b64u(randomBytes(32));
    await this.leaveFor(o, await tokenNonce(op, n, key), { op, team, n, v, key }, false);
  }

  startCancelRecovery(team: string, o: RedirectOptions) { return this.startReKey("cancel", team, o); }
  startRekey(team: string, o: RedirectOptions) { return this.startReKey("rekey", team, o); }

  /** On the page the provider returned to: completes what a start* began and answers its result; undefined when there is nothing to finish (or the person came back with Back, which drops the pending D). A failure drops it too. */
  async finishRedirect(): Promise<TeamRedirectResult | undefined> {
    let r;
    try { r = takeRedirect<Flow>(this.host(), this.pendingKey(), "team"); } catch (e) { await this.store.delete(PENDING).catch(() => undefined); throw e; }
    if (r === "exit") { await this.store.delete(PENDING); return undefined; }
    if (!r) return undefined;
    const { rec, token } = r, f = rec as Pending & Flow;
    const pending = f.op === "cancel" || f.op === "rekey" ? undefined : await this.store.get(PENDING);
    try {
      if (f.op === "cancel" || f.op === "rekey") {
        const m = await this.member(f.team);
        if (await rawPub(m.pair.publicKey) !== f.key) throw new BrowserError("not_member");
        const { entry } = await this.submitReKey(f.op === "cancel" ? "cancel-recovery" : "rekey", f.key, m.pair, f.team, f.n, f.v, await fromToken(rec.provider, token, this.appId, f.v));
        return { op: f.op, team: f.team, entry };
      }
      if (!pending || pending.team !== f.team || await rawPub(pending.pair.publicKey) !== f.key) throw new BrowserError("no_key");
      const e = f as Extract<Flow, { nameHash: string }>;
      const adopt: Adopt = (entry) => this.adopt(pending.pair, e.team, entry, e.nameHash);
      const p = await fromToken(rec.provider, token, this.appId, e.v);
      if (e.op === "recover") {
        const { entry } = await this.submitRecover(pending.pair, e.key, adopt, e.team, { team: e.team, [e.field]: e.reference, nameHash: e.nameHash }, e.removeOthers, p);
        return { op: "recover", team: e.team, entry };
      }
      return { op: e.op, ...(await this.submitEnter(pending.pair, e.key, adopt, e.op, e.team, e.q, e.nameHash, e.n, e.v, p)) };
    } finally {
      if (f.op !== "cancel" && f.op !== "rekey") await this.store.delete(PENDING).catch(() => undefined);
    }
  }

  invite(team: string) { return this.call(team, "invite") as Promise<{ id: string; team: string; secret: string }>; }
  async revokeInvite(team: string, id: string): Promise<void> { await this.call(team, "invite/revoke", { id }); }
  async listInvites(team: string) { return (await this.call(team, "invite/list")).invites as { id: string; member: string; created: number }[]; }
  async setRole(team: string, member: string, role: TeamRole): Promise<void> { await this.call(team, "role", { member, role }); }
  async remove(team: string, member: string): Promise<void> { await this.call(team, "remove", { member }); }
  me(team: string) { return this.call(team, "me") as unknown as Promise<TeamMe>; }

  /** team/leave (the last member leaving deletes the team: answers true); this device then drops its key and the team's data keys. */
  leave(team: string): Promise<boolean> { return this.gone(team, "leave"); }

  /** team/delete (the representative): the whole team; this device then drops its key and the team's data keys. */
  deleteTeam(team: string): Promise<boolean> { return this.gone(team, "delete"); }

  /** Drops this device's keys of [team] (and the pending one if it is that team's) and the team's data keys, with no call to the server: the membership stays, leave is the call that leaves. A no-op when this device holds none. */
  async forget(team: string): Promise<void> {
    try {
      const pending = async () => { if ((await this.store.get(PENDING))?.team === team) await this.store.delete(PENDING); };
      await every([...(await this.store.labels(team)).map((l) => this.store.delete(l)), pending()]);
    } finally { this.wipe(team); }
  }

  private async gone(team: string, route: "leave" | "delete"): Promise<boolean> {
    const m = await this.member(team);
    const a = await this.post(this.options.teamUrl + route, m.pair, {});
    try {
      // the key that signed goes last and only after all others went: a repeated leave is then refused and never ends another membership
      const signed = await deviceLabel(this.appId, team, m.entry);
      await every((await this.store.labels(team)).filter((l) => l !== signed).map((l) => this.store.delete(l)));
      await this.store.delete(signed);
    } finally { this.wipe(team); }
    return a.deleted === true;
  }

  // ---- the data key: in memory only

  /** team/key: the live versions replace what was held; answers their numbers. */
  async dataKeys(team: string): Promise<number[]> {
    const mark = this.wipeMark(team);
    const a = await this.call(team, "key");
    const got = new Map<number, Uint8Array>();
    for (const k of Array.isArray(a.keys) ? (a.keys as { n?: unknown; key?: unknown }[]) : []) {
      const key = canon(k?.key, 32);
      if (!key || typeof k.n !== "number" || !Number.isSafeInteger(k.n) || k.n < 1 || k.n > 0xffffffff) { got.forEach((b) => b.fill(0)); throw new BrowserError("bad_response"); }
      got.set(k.n, key);
    }
    if (!got.size) throw new BrowserError("bad_response");
    // SEC-293: an answer overtaken by a wipe, leave or forget is zeroed and not kept
    if (this.wipeMark(team) !== mark) { got.forEach((b) => b.fill(0)); return []; }
    this.clearHeld(team);
    this.dk.set(team, got);
    return [...got.keys()];
  }

  private wipeMark(team: string): string { return `${this.wipedAll}.${this.wipedTeam.get(team) ?? 0}`; }

  private clearHeld(team: string): void {
    this.dk.get(team)?.forEach((b) => b.fill(0));
    this.dk.delete(team);
  }

  /** Zeroes the data keys of one team, or of all. */
  wipe(team?: string): void {
    if (team === undefined) this.wipedAll++;
    else this.wipedTeam.set(team, (this.wipedTeam.get(team) ?? 0) + 1);
    for (const t of team === undefined ? [...this.dk.keys()] : [team]) this.clearHeld(t);
  }

  private keyOf(team: string, n?: number): [number, Uint8Array] {
    const keys = this.dk.get(team);
    const at = n ?? (keys ? Math.max(...keys.keys()) : undefined);
    const key = at === undefined ? undefined : keys?.get(at);
    if (at === undefined || !key) throw new BrowserError("no_data_key");
    return [at, key];
  }

  async seal(team: string, context: string, plain: Uint8Array): Promise<string> {
    const [n, key] = this.keyOf(team);
    return sealRecord(this.appId, team, n, key, context, plain);
  }

  async open(team: string, context: string, record: string): Promise<Uint8Array> {
    return openRecord(this.appId, team, this.keyOf(team, recordVersion(record))[1], context, record);
  }

  /** The record under the current version. */
  async reseal(team: string, context: string, record: string): Promise<string> {
    const plain = await this.open(team, context, record);
    try { return await this.seal(team, context, plain); } finally { plain.fill(0); }
  }

  /** team/me answered `me`: its until statement checked (docs/team.md 12.5). */
  verifyUntil(team: string, me: Pick<TeamMe, "until" | "representativeKeys">): Promise<boolean> {
    return verifyUntilStatement(this.appId, team, me.until, me.representativeKeys);
  }
}

// ---- InvitePage

export interface InvitePageOptions {
  appId: string;
  /** The product's team routes up to and including the slash. */
  teamUrl: string;
  team: string;
  /** The invite's secret (parseInvite). */
  invite: string;
  fetch?: typeof fetch;
  /** Called with each new link, its QR as an SVG string and its expiry (ms). */
  onQr: (qr: { link: string; svg: string; exp: number }) => void;
  /** Called with the code of a refresh that failed after start() (the first failure is thrown by start()). */
  onError?: (code: string) => void;
}

const REFRESH_MS = 300_000;

/** The page of an invite: team/qr (unsigned) now and every 5 minutes, the lbt1 link as a QR. */
export class InvitePage {
  private timer: ReturnType<typeof setInterval> | undefined;
  private link: string | undefined;
  constructor(private readonly o: InvitePageOptions) { checkBaseUrl(o.teamUrl); }

  private async refresh(): Promise<void> {
    let r: Response;
    try { r = await (this.o.fetch ?? ((i, n) => fetch(i, n)))(this.o.teamUrl + "qr", { redirect: "error", method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ team: this.o.team, invite: this.o.invite }) }); } catch { throw new BrowserError("request_failed"); }
    const v = (await r.json().catch(() => ({}))) as { q?: unknown; exp?: unknown; error?: unknown };
    if (!r.ok) throw new BrowserError(typeof v.error === "string" ? v.error : "request_failed");
    if (!canon(v.q, 16) || typeof v.exp !== "number") throw new BrowserError("bad_response");
    this.link = JOIN + this.o.appId + "#lbt1:" + this.o.team + "." + v.q;
    this.o.onQr({ link: this.link, svg: qrSvg(this.link), exp: v.exp });
  }

  async start(): Promise<void> {
    this.stop();
    await this.refresh();
    this.timer = setInterval(() => { this.refresh().catch((e: unknown) => this.o.onError?.(e instanceof BrowserError ? e.code : "request_failed")); }, REFRESH_MS);
  }

  stop(): void {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
  }

  /** The lbt1 link of the current q, for the "continue on this device" button; undefined before the first answer. */
  continueLink(): string | undefined { return this.link; }
}
