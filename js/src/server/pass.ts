import { aesKey, b64u, constantTimeEqual, fromB64u, fromUtf8, hmacSha256, keyBytes, open, randomBytes, seal, utf8 } from "./crypto.js";
import { fail } from "./errors.js";

export type Store = "apple" | "google";
export type Kind = "subscription" | "one_time" | "consumable";
/** A contract the pass refers to. id: Apple originalTransactionId, Google purchase token. */
export type Ref = { store: Store; kind: "subscription" | "one_time"; id: string; productId: string; sandbox?: true };

export type PassBody = { k: string; refs: Ref[]; pid: string; label: string; iat: number; ren: number };

export type PassKey = { id: string; key: Uint8Array | string };
export type PassKeys = { current: PassKey; previous?: PassKey };

const PREFIX = "v1";
const aad = (id: string) => utf8("lb-pass-" + PREFIX + "." + id);

export class PassCodec {
  private readonly keys: Map<string, Promise<CryptoKey>>;
  private readonly currentId: string;

  constructor(keys: PassKeys) {
    if (!/^[A-Za-z0-9_-]{1,16}$/.test(keys.current.id) || (keys.previous && !/^[A-Za-z0-9_-]{1,16}$/.test(keys.previous.id))) throw new Error("pass key id");
    this.currentId = keys.current.id;
    this.keys = new Map([[keys.current.id, aesKey(keyBytes(keys.current.key))]]);
    if (keys.previous && keys.previous.id !== keys.current.id) this.keys.set(keys.previous.id, aesKey(keyBytes(keys.previous.key)));
  }

  async seal(body: PassBody, iv?: Uint8Array): Promise<string> {
    const data = await seal(await this.keys.get(this.currentId)!, utf8(JSON.stringify(body)), aad(this.currentId), iv);
    return PREFIX + "." + this.currentId + "." + b64u(data);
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
    try {
      const body = JSON.parse(fromUtf8(plain)) as PassBody;
      if (typeof body.k !== "string" || !Array.isArray(body.refs) || typeof body.pid !== "string" || typeof body.ren !== "number") return fail("pass_invalid");
      return body;
    } catch {
      return fail("pass_invalid");
    }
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
