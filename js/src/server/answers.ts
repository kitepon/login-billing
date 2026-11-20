import type { Ref } from "./pass.js";
import { LoginBillingError } from "./errors.js";
import { StoreUnreachable, type Answer, type StoreClient } from "./stores/types.js";

export const refKey = (r: Ref) => r.store + ":" + r.kind + ":" + r.productId + ":" + r.id;

/** Best effort, per process: store answers for a few minutes, and what each K's latest device request showed. */
export class Answers {
  private readonly cache = new Map<string, { answer: Answer; at: number }>();
  private readonly perK = new Map<string, "active" | "none">();

  constructor(private readonly ttlMs: number, private readonly now: () => number) {}

  remember(ref: Ref, answer: Answer) {
    if (this.cache.size > 50_000) this.cache.delete(this.cache.keys().next().value!);
    this.cache.set(refKey(ref), { answer, at: this.now() });
  }

  /** The store's answer; when the store cannot be reached, the last one in memory; with none, "unknown" (served, asked again next time). */
  async ask(client: StoreClient, ref: Ref): Promise<Answer | "unknown"> {
    const saved = this.cache.get(refKey(ref));
    if (saved && this.now() - saved.at < this.ttlMs) return saved.answer;
    try {
      const answer = await client.ask(ref);
      this.remember(ref, answer);
      return answer;
    } catch (error) {
      // Anything else is a bug or a malformed answer: never let its text reach the product.
      if (!(error instanceof StoreUnreachable)) throw new LoginBillingError("internal");
      return saved?.answer ?? "unknown";
    }
  }

  setK(k: string, state: "active" | "none") {
    this.perK.delete(k);
    if (this.perK.size > 100_000) this.perK.delete(this.perK.keys().next().value!);
    this.perK.set(k, state);
  }

  known(k: string): "active" | "none" | "unknown" {
    return this.perK.get(k) ?? "unknown";
  }
}
