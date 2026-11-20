// WebCrypto only (Node >= 22 and workerd). No node: imports.
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const utf8 = (s: string): Uint8Array => encoder.encode(s);
export const fromUtf8 = (b: Uint8Array): string => decoder.decode(b);

export function b64u(bytes: Uint8Array): string {
  let s = "";
  for (const byte of bytes) s += String.fromCharCode(byte);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64u(text: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("base64url");
  const s = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export const b64uJson = (value: unknown): string => b64u(utf8(JSON.stringify(value)));
export const jsonFromB64u = (text: string): unknown => JSON.parse(fromUtf8(fromB64u(text)));

export const randomBytes = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));

const buf = (b: Uint8Array): ArrayBuffer => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buf(data)));
}

export const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", buf(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, buf(data)));
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

export async function aesKey(raw: Uint8Array): Promise<CryptoKey> {
  if (raw.length !== 32) throw new Error("pass key must be 32 bytes");
  return crypto.subtle.importKey("raw", buf(raw), "AES-GCM", false, ["encrypt", "decrypt"]);
}

/** AES-256-GCM: returns iv (12 bytes) followed by ciphertext+tag. */
export async function seal(key: CryptoKey, plain: Uint8Array, aad: Uint8Array, iv = randomBytes(12)): Promise<Uint8Array> {
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: buf(iv), additionalData: buf(aad) }, key, buf(plain)));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv);
  out.set(ct, iv.length);
  return out;
}

export async function open(key: CryptoKey, data: Uint8Array, aad: Uint8Array): Promise<Uint8Array | undefined> {
  if (data.length < 12 + 16) return undefined;
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf(data.subarray(0, 12)), additionalData: buf(aad) }, key, buf(data.subarray(12))));
  } catch {
    return undefined;
  }
}

function pemToDer(pem: string): Uint8Array {
  const body = pem.replace(/-----(BEGIN|END) [A-Z ]+-----/g, "").replace(/\s+/g, "");
  const s = atob(body);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export type JwtSigner = (signingInput: string) => Promise<string>;

/** ES256 (App Store Server API keys, .p8 PKCS#8). WebCrypto gives r||s, which is the JWS form. */
export async function es256Signer(pkcs8Pem: string): Promise<JwtSigner> {
  const key = await crypto.subtle.importKey("pkcs8", buf(pemToDer(pkcs8Pem)), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  return async (input) => b64u(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, buf(utf8(input)))));
}

/** RS256 (Google service account private_key, PKCS#8). */
export async function rs256Signer(pkcs8Pem: string): Promise<JwtSigner> {
  const key = await crypto.subtle.importKey("pkcs8", buf(pemToDer(pkcs8Pem)), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  return async (input) => b64u(new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, buf(utf8(input)))));
}

export async function signJwt(header: Record<string, unknown>, claims: Record<string, unknown>, signer: JwtSigner): Promise<string> {
  const input = b64uJson(header) + "." + b64uJson(claims);
  return input + "." + (await signer(input));
}

export async function verifyRs256(jwk: JsonWebKey, signingInput: string, signature: Uint8Array): Promise<boolean> {
  const key = await crypto.subtle.importKey("jwk", { ...jwk, alg: "RS256", ext: true }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  return crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, buf(signature), buf(utf8(signingInput)));
}

/** Payload of a JWS whose authenticity comes from the TLS channel it arrived on (store API answers). */
export function jwsPayload(jws: string): Record<string, unknown> {
  const part = jws.split(".")[1];
  if (!part) throw new Error("jws");
  const value = jsonFromB64u(part);
  if (!value || typeof value !== "object") throw new Error("jws");
  return value as Record<string, unknown>;
}

/** Accepts raw bytes or base64url text for configured secrets. */
export const keyBytes = (k: Uint8Array | string): Uint8Array => (typeof k === "string" ? fromB64u(k) : k);
