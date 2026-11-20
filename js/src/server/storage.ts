/** The only thing the library writes: handoff slots and refused pass ids, each with an expiry. Supplied by the product. */
export interface Storage {
  get(key: string): Promise<string | undefined>;
  put(key: string, value: string, ttlMs: number): Promise<void>;
  delete(key: string): Promise<void>;
}

/** For single-process servers and tests. Runtimes without shared memory (workerd) must supply a real Storage. */
export class MemoryStorage implements Storage {
  private readonly items = new Map<string, { value: string; until: number }>();
  constructor(private readonly now: () => number = Date.now) {}

  async get(key: string) {
    const item = this.items.get(key);
    if (!item) return undefined;
    if (item.until <= this.now()) { this.items.delete(key); return undefined; }
    return item.value;
  }

  async put(key: string, value: string, ttlMs: number) {
    this.sweep();
    this.items.set(key, { value, until: this.now() + ttlMs });
  }

  async delete(key: string) { this.items.delete(key); }

  private sweep() {
    if (this.items.size < 10_000) return;
    const t = this.now();
    for (const [key, item] of this.items) if (item.until <= t) this.items.delete(key);
  }
}
