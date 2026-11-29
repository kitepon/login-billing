// AES-256-GCM as the team model uses it everywhere (docs/team.md): blob = nonce(12) | ciphertext | tag(16), aad a UTF-8 text. WebCrypto only.
import { randomBytes, utf8 } from "../crypto.js";

const buf = (b: Uint8Array): ArrayBuffer => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;

async function aesKey(key: Uint8Array, use: "encrypt" | "decrypt"): Promise<CryptoKey> {
  if (key.length !== 32) throw new Error("aead: key must be 32 bytes");
  return crypto.subtle.importKey("raw", buf(key), "AES-GCM", false, [use]);
}

export async function aeadSeal(key: Uint8Array, aad: string, plain: Uint8Array, nonce: Uint8Array = randomBytes(12)): Promise<Uint8Array> {
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: buf(nonce), additionalData: buf(utf8(aad)), tagLength: 128 }, await aesKey(key, "encrypt"), buf(plain)));
  const out = new Uint8Array(12 + ct.length);
  out.set(nonce, 0); out.set(ct, 12);
  return out;
}

/** Throws on any failure (wrong key, aad or a changed byte). */
export async function aeadOpen(key: Uint8Array, aad: string, blob: Uint8Array): Promise<Uint8Array> {
  if (blob.length < 12 + 16) throw new Error("aead: blob too short");
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf(blob.subarray(0, 12)), additionalData: buf(utf8(aad)), tagLength: 128 }, await aesKey(key, "decrypt"), buf(blob.subarray(12))));
}
