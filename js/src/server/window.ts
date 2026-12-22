// The master-key window (contract 1.64 section 12.7, docs/team.md): the server never holds the master key beside the data it protects.
// WebCrypto only. brokerWindow lives in its own entry (js/src/window-broker) because it needs node:net.
import { aeadOpen, aeadSeal } from "./aead.js";
import { refuse } from "./errors.js";

type Maybe<T> = T | Promise<T>;

export interface KeyWindow {
  /** The key name new items are wrapped under. */
  current(): Maybe<string>;
  /** AES-256-GCM: blob = nonce(12) | ciphertext | tag(16); aad at most 256 characters, data 1 to 1024 bytes. */
  wrap(name: string, data: Uint8Array, aad: string): Promise<Uint8Array>;
  unwrap(name: string, blob: Uint8Array, aad: string): Promise<Uint8Array>;
}

export const WINDOW_LIMITS = { aad: 256, dataMax: 1024 } as const;

/** shortcut: the key is in the server process and the operator's store, so it is weaker than a broker; for tests and operators who accept that. Not for the Owner's products (his no-copy rule for master keys). */
export function keyWindow(o: { keys: Record<string, Uint8Array>; current: string }): KeyWindow {
  if (!(o.current in o.keys)) throw new Error("keyWindow: current names no key");
  for (const k of Object.values(o.keys)) if (k.length !== 32) throw new Error("keyWindow: keys are 32 bytes");
  const find = (name: string) => o.keys[name] ?? refuse("window_unavailable");
  const check = (aad: string, data?: Uint8Array) => { if (aad.length > WINDOW_LIMITS.aad || (data && (data.length < 1 || data.length > WINDOW_LIMITS.dataMax))) refuse("bad_request"); };
  return {
    current: () => o.current,
    async wrap(name, data, aad) { check(aad, data); return aeadSeal(find(name), aad, data); },
    async unwrap(name, blob, aad) {
      check(aad);
      try { return await aeadOpen(find(name), aad, blob); } catch (e) { if (typeof (e as { code?: unknown }).code === "string") throw e; return refuse("window_denied"); }
    },
  };
}
