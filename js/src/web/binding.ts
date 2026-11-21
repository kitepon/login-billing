// Handoff payload check (contract 1.17; docs/wire-v1.md "Handoff payloads"): HMAC-SHA-256 with WebCrypto, end to end between two devices.
// The secret lives in memory only; nothing here logs or throws text that carries it.

const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export const SECRET_BYTES = 10;
export const MAX_PAYLOAD = 1024;

export function b64u(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64u(text: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("bad_request");
  const s = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

/** 10 bytes as 16 Crockford base32 characters (big-endian, 5 bits each). */
export function crockford(secret: Uint8Array): string {
  let bits = 0n;
  for (const b of secret) bits = (bits << 8n) | BigInt(b);
  let out = "";
  for (let i = 15; i >= 0; i--) out += ALPHABET[Number((bits >> BigInt(i * 5)) & 31n)];
  return out;
}

/** The typed form: the server's code, a space, the secret in 4 groups of 4. */
export const typedForm = (serverCode: string, secret: Uint8Array) => serverCode + " " + crockford(secret).match(/.{4}/g)!.join("-");

const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};
const PREFIX = new TextEncoder().encode("lbh1");

/** "lbh1" || 0x01 || payloadS (no slot id: the starter learns it only from the start answer; contract 1.17). */
export const starterInput = (payloadS: Uint8Array) => concat(PREFIX, Uint8Array.of(1), payloadS);

/** "lbh1" || 0x02 || u8(len slotId) || slotId || u16be(len payloadS) || payloadS || payloadA */
export function approverInput(slotId: string, payloadS: Uint8Array, payloadA: Uint8Array): Uint8Array {
  const slot = new TextEncoder().encode(slotId);
  return concat(PREFIX, Uint8Array.of(2, slot.length), slot, Uint8Array.of(payloadS.length >> 8, payloadS.length & 255), payloadS, payloadA);
}

const key = (secret: Uint8Array) => crypto.subtle.importKey("raw", secret as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);

export async function tag(secret: Uint8Array, input: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.sign("HMAC", await key(secret), input as BufferSource));
}

/** Constant time (WebCrypto verify). A missing or malformed tag is false. */
export async function verify(secret: Uint8Array, input: Uint8Array, tagText: unknown): Promise<boolean> {
  if (typeof tagText !== "string") return false;
  let t: Uint8Array;
  try { t = fromB64u(tagText); } catch { return false; }
  if (t.length !== 32) return false;
  return crypto.subtle.verify("HMAC", await key(secret), t as BufferSource, input as BufferSource);
}
