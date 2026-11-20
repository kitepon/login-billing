import { hex, hmacSha256, utf8 } from "./crypto.js";

export type Provider = "apple" | "google";

/** K = lowercase UUID from the first 16 bytes of HMAC-SHA256(kKey, provider + ":" + subject), version 4 / RFC 4122 variant bits set. */
export async function deriveKWith(kKey: Uint8Array, provider: Provider, subject: string): Promise<string> {
  const b = (await hmacSha256(kKey, utf8(provider + ":" + subject))).slice(0, 16);
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = hex(b);
  return h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16) + "-" + h.slice(16, 20) + "-" + h.slice(20);
}

export const isK = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
