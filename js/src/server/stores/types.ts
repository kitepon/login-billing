import type { Ref } from "../pass.js";

/** What a store said about one contract. Built only from the store's own TLS answer. */
export type Answer = {
  alive: boolean;
  productId: string;
  expiresAt?: string;
  /** appAccountToken / obfuscatedExternalAccountId, lowercased; absent when the purchase carries no mark. */
  mark?: string;
  /** The store stated the purchase is over for everybody (expired, refunded, revoked). Never set from a missing or unreadable answer. */
  ended?: true;
};

export interface StoreClient {
  ask(ref: Ref): Promise<Answer>;
}

/** The store does not know this receipt, or it is not for this app: the receipt is "invalid" (never an error of the call). */
export class ReceiptInvalid extends Error {
  constructor() { super("receipt_invalid"); }
}

/** Store could not be reached or answered with an error that is not "unknown purchase". */
export class StoreUnreachable extends Error {
  constructor() { super("store_unreachable"); }
}
