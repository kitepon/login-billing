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
  /**
   * Optional (1.34): counts [count] requests in one call, as [count] hits would. The library's own storages have it, so the receipts of one
   * call cost one storage call; a product's storage need not: then hit is called once per request.
   */
  hitMany?(key: string, limit: number, windowMs: number, count: number): Promise<boolean>;
}

const REFUSAL = /^(refused|notbefore):/;

/** Thrown by a Storage that cannot take more entries; the handler answers rate_limited. */
export class StorageFull extends Error {
  constructor() { super("storage_full"); }
}

/**
 * For tests and single-process tools; a product names its production storage. Runtimes without shared memory (workerd) must supply a real
 * Storage (a Durable Object). 1.34 (N12): refusal records (refused:, notbefore:) are kept outside the cap, so other records never refuse one.
 */
export class MemoryStorage implements Storage {
  private readonly items = new Map<string, { value: string; until: number }>();
  private nextSweep = 0;
  private refusalCount = 0;
  constructor(private readonly now: () => number = Date.now, private readonly maxEntries = 100_000) {}

  async get(key: string) {
    const item = this.items.get(key);
    if (!item) return undefined;
    if (item.until <= this.now()) { this.drop(key); return undefined; }
    return item.value;
  }

  async put(key: string, value: string, ttlMs: number) {
    if (!this.items.has(key) && !REFUSAL.test(key) && this.items.size - this.refusalCount >= this.maxEntries) {
      // Sweep at most once a second, so a full store does not cost a scan per write.
      if (this.now() >= this.nextSweep) {
        this.nextSweep = this.now() + 1000;
        const t = this.now();
        for (const [k, item] of this.items) if (item.until <= t) this.drop(k);
      }
      if (this.items.size - this.refusalCount >= this.maxEntries) throw new StorageFull();
    }
    if (REFUSAL.test(key) && !this.items.has(key)) this.refusalCount++;
    this.items.set(key, { value, until: this.now() + ttlMs });
  }

  private drop(key: string) {
    if (this.items.delete(key) && REFUSAL.test(key)) this.refusalCount--;
  }

  async delete(key: string) { this.drop(key); }

  hit(key: string, limit: number, windowMs: number) { return this.hitMany(key, limit, windowMs, 1); }

  async hitMany(key: string, limit: number, windowMs: number, count: number) {
    const t = this.now();
    const item = this.items.get(key);
    const n = (item && item.until > t ? Number(item.value) : 0) + count;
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
    this.drop(key);
    return item && item.until > this.now() ? item.value : undefined;
  }
}
