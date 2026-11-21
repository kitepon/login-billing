/**
 * The only thing the library writes: nonces, handoff slots, refused pass ids, notBefore records and (1.20) web-login records and proof codes,
 * each with an expiry. Supplied by the product, or durableObjectStorage on workerd.
 */
export interface Storage {
  get(key: string): Promise<string | undefined>;
  put(key: string, value: string, ttlMs: number): Promise<void>;
  delete(key: string): Promise<void>;
  /**
   * Reads and deletes in one call (contract 1.20, required): every one-use record is spent by it, so of two parallel requests exactly one gets it.
   * A get followed by a delete let both pass across Durable Object calls (BellTeam's Worker on 0.7.2).
   */
  take(key: string): Promise<string | undefined>;
  /**
   * Counts one request of [key] in a fixed window of [windowMs] and answers whether it is within [limit] (contract 1.21: the per-caller limit
   * is counted where every isolate sees it). A storage that cannot hold one more counter answers true: the limit is lost, never the service.
   */
  hit(key: string, limit: number, windowMs: number): Promise<boolean>;
}

/** Thrown by a Storage that cannot take more entries; the handler answers rate_limited. */
export class StorageFull extends Error {
  constructor() { super("storage_full"); }
}

/** For single-process servers and tests. Runtimes without shared memory (workerd) must supply a real Storage (a Durable Object). */
export class MemoryStorage implements Storage {
  private readonly items = new Map<string, { value: string; until: number }>();
  private nextSweep = 0;
  constructor(private readonly now: () => number = Date.now, private readonly maxEntries = 100_000) {}

  async get(key: string) {
    const item = this.items.get(key);
    if (!item) return undefined;
    if (item.until <= this.now()) { this.items.delete(key); return undefined; }
    return item.value;
  }

  async put(key: string, value: string, ttlMs: number) {
    if (!this.items.has(key) && this.items.size >= this.maxEntries) {
      // Sweep at most once a second, so a full store does not cost a scan per write.
      if (this.now() >= this.nextSweep) {
        this.nextSweep = this.now() + 1000;
        const t = this.now();
        for (const [k, item] of this.items) if (item.until <= t) this.items.delete(k);
      }
      if (this.items.size >= this.maxEntries) throw new StorageFull();
    }
    this.items.set(key, { value, until: this.now() + ttlMs });
  }

  async delete(key: string) { this.items.delete(key); }

  async hit(key: string, limit: number, windowMs: number) {
    const t = this.now();
    const item = this.items.get(key);
    const n = item && item.until > t ? Number(item.value) + 1 : 1;
    try {
      await this.put(key, String(n), item && item.until > t ? item.until - t : windowMs);
    } catch (e) {
      if (e instanceof StorageFull) return true;
      throw e;
    }
    return n <= limit;
  }

  // No await between the read and the delete: that is what makes it one call.
  async take(key: string) {
    const item = this.items.get(key);
    this.items.delete(key);
    return item && item.until > this.now() ? item.value : undefined;
  }
}
