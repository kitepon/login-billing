import { aesKey, b64u, constantTimeEqual, fromB64u, fromUtf8, hmacSha256, keyBytes, open, randomBytes, seal, utf8 } from "./crypto.js";
import { fail } from "./errors.js";

export type Store = "apple" | "google";
export type Kind = "subscription" | "one_time" | "consumable";
/** A contract the pass refers to. id: Apple originalTransactionId, Google purchase token. */
export type Ref = { store: Store; kind: "subscription" | "one_time"; id: string; productId: string; sandbox?: true };
/** "store": issued by signIn (a phone with the store receipt); "handoff": issued by a QR confirm. */
export type PassKind = "store" | "handoff";

/** iat: when this login started (ms, unchanged by renewal); ren: last renewal (ms). */
export type PassBody = { k: string; kind: PassKind; refs: Ref[]; pid: string; label: string; iat: number; ren: number };

export type PassKey = { id: string; key: Uint8Array | string };
export type PassKeys = { current: PassKey; previous?: PassKey };

const PREFIX = "v1";
export const MAX_REFS = 10;
export const MAX_PASS_BYTES = 3500;
const aad = (id: string) => utf8("lb-pass-" + PREFIX + "." + id);
const ID = /^[A-Za-z0-9_-]{1,16}$/;

/** Compact sealed form, so ten refs with long Google purchase tokens still fit a cookie. */
type Wire = { k: string; d: "s" | "h"; r: [string, string, string, string, 1?][]; p: string; l: string; i: number; n: number };
const toWire = (b: PassBody): Wire => ({
  k: b.k,
  d: b.kind === "store" ? "s" : "h",
  r: b.refs.map((r) => (r.sandbox ? [r.store === "apple" ? "a" : "g", r.kind === "subscription" ? "s" : "o", r.id, r.productId, 1] : [r.store === "apple" ? "a" : "g", r.kind === "subscription" ? "s" : "o", r.id, r.productId])),
  p: b.pid,
  l: b.label,
  i: b.iat,
  n: b.ren,
});
function fromWire(w: Wire): PassBody | undefined {
  if (typeof w?.k !== "string" || !Array.isArray(w.r) || typeof w.p !== "string" || typeof w.i !== "number" || typeof w.n !== "number") return undefined;
  const refs: Ref[] = [];
  for (const x of w.r) {
    if (!Array.isArray(x) || typeof x[2] !== "string" || typeof x[3] !== "string") return undefined;
    refs.push({ store: x[0] === "a" ? "apple" : "google", kind: x[1] === "s" ? "subscription" : "one_time", id: x[2], productId: x[3], ...(x[4] === 1 ? { sandbox: true as const } : {}) });
  }
  // A pass without a kind is never trusted as a phone.
  return { k: w.k, kind: w.d === "s" ? "store" : "handoff", refs, pid: w.p, label: typeof w.l === "string" ? w.l : "", iat: w.i, ren: w.n };
}

export class PassCodec {
  private readonly keys: Map<string, Promise<CryptoKey>>;
  private readonly currentId: string;

  constructor(keys: PassKeys) {
    if (!ID.test(keys.current.id) || (keys.previous && !ID.test(keys.previous.id))) throw new Error("pass key id");
    if (keys.previous && keys.previous.id === keys.current.id) throw new Error("pass key ids must differ");
    for (const k of [keys.current, keys.previous]) if (k && keyBytes(k.key).length !== 32) throw new Error("pass key must be 32 bytes");
    this.currentId = keys.current.id;
    this.keys = new Map([[keys.current.id, aesKey(keyBytes(keys.current.key))]]);
    if (keys.previous) this.keys.set(keys.previous.id, aesKey(keyBytes(keys.previous.key)));
  }

  /** Seals the body; keeps at most MAX_REFS refs (newest) and drops the oldest until the pass is under MAX_PASS_BYTES. */
  async seal(body: PassBody, iv?: Uint8Array): Promise<string> {
    let refs = body.refs.slice(-MAX_REFS);
    for (;;) {
      const data = await seal(await this.keys.get(this.currentId)!, utf8(JSON.stringify(toWire({ ...body, refs }))), aad(this.currentId), iv);
      const token = PREFIX + "." + this.currentId + "." + b64u(data);
      if (token.length < MAX_PASS_BYTES || !refs.length) return token;
      refs = refs.slice(1);
    }
  }

  /** Opens a pass sealed with the current or the previous key. Anything else: pass_invalid. */
  async open(token: string): Promise<PassBody> {
    const [v, id, data, extra] = typeof token === "string" ? token.split(".") : [];
    const key = id ? this.keys.get(id) : undefined;
    if (v !== PREFIX || !key || !data || extra !== undefined || token.length > 8192) return fail("pass_invalid");
    let bytes: Uint8Array;
    try { bytes = fromB64u(data); } catch { return fail("pass_invalid"); }
    const plain = await open(await key, bytes, aad(id!));
    if (!plain) return fail("pass_invalid");
    let body: PassBody | undefined;
    try { body = fromWire(JSON.parse(fromUtf8(plain)) as Wire); } catch { body = undefined; }
    return body ?? fail("pass_invalid");
  }
}

/** Pass id = 12 random bytes + first 8 bytes of HMAC(kKey, "pid:" + K + ":" + random), base64url. Proves "same K" without a record. */
export async function newPassId(kKey: Uint8Array, k: string, random = randomBytes(12)): Promise<string> {
  const tag = (await hmacSha256(kKey, utf8("pid:" + k + ":" + b64u(random)))).slice(0, 8);
  const out = new Uint8Array(20);
  out.set(random);
  out.set(tag, 12);
  return b64u(out);
}

export async function passIdBelongsTo(kKey: Uint8Array, k: string, pid: string): Promise<boolean> {
  let raw: Uint8Array;
  try { raw = fromB64u(pid); } catch { return false; }
  if (raw.length !== 20) return false;
  const tag = (await hmacSha256(kKey, utf8("pid:" + k + ":" + b64u(raw.slice(0, 12))))).slice(0, 8);
  return constantTimeEqual(tag, raw.slice(12));
}
