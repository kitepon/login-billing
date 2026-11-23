import { StorageFull, type Storage } from "./storage.js";

/**
 * Storage for workerd (contract 1.20): one Durable Object holds every record, so get / put / delete / take run inside it, one request at a time
 * (the object's input gate), and take is one read-and-delete. Expiry by alarm. A budget per record kind keeps anonymous writes (sign-in nonces,
 * old handoff slots, web-sign-in starts) from pushing out the others; refused pass ids and notBefore records have none, since refusing those
 * writes would lose a stop. A full kind answers rate_limited for that kind only.
 * Spoken to by fetch, so the package never imports cloudflare:workers. shortcut: one object for the whole product; shard by name if it ever
 * becomes the bottleneck.
 */

/** The Durable Object storage API the class uses (a subset of DurableObjectStorage). */
type ObjectStorage = {
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
  delete(key: string): Promise<boolean>;
  list<T>(options?: { prefix?: string; start?: string; limit?: number }): Promise<Map<string, T>>;
  getAlarm(): Promise<number | null>;
  setAlarm(at: number): Promise<void>;
};
type ObjectState = { storage: ObjectStorage };
type Item = { v: string; u: number };

/** Records per kind (the key's prefix before ":"). Kinds not listed (refused, notbefore) have no budget. */
export const DEFAULT_BUDGETS: Readonly<Record<string, number>> = { nonce: 20_000, slot: 20_000, code: 20_000, sslot: 20_000, scode: 20_000, weblogin: 20_000, wstate: 20_000, proof: 20_000, hit: 50_000 };
const SWEEP_MS = 10 * 60_000;
const COUNT = "#n:";
const RECORD = "r:";

/**
 * Export it from the Worker and bind it as a Durable Object namespace. To set other budgets, extend it:
 * `export class LBStorage extends LoginBillingStorageObject { budgets = { ...DEFAULT_BUDGETS, nonce: 50_000 } }`.
 */
export class LoginBillingStorageObject {
  budgets: Record<string, number> = { ...DEFAULT_BUDGETS };
  protected now: () => number = Date.now;

  constructor(private readonly state: ObjectState, _env?: unknown) {}

  private kind(key: string) { return key.slice(0, Math.max(0, key.indexOf(":"))); }
  private budgeted(kind: string) { return Object.hasOwn(this.budgets, kind); }
  private swept = new Map<string, number>();

  /** 1.34 (N09): a kind at its budget first drops its expired records (at most once a second), so they never count. */
  private async sweepKind(kind: string) {
    const t = this.now();
    if ((this.swept.get(kind) ?? 0) > t) return;
    this.swept.set(kind, t + 1000);
    let start: string | undefined;
    for (;;) {
      const batch = await this.state.storage.list<Item>({ prefix: RECORD + kind + ":", limit: 1000, ...(start ? { start } : {}) });
      for (const [k, item] of batch) if (k !== start && item.u <= t) await this.remove(k.slice(RECORD.length));
      if (batch.size < 1000) break;
      start = [...batch.keys()].pop();
    }
  }

  private async count(kind: string, delta: number) {
    if (!this.budgeted(kind)) return;
    const n = Math.max(0, ((await this.state.storage.get<number>(COUNT + kind)) ?? 0) + delta);
    await this.state.storage.put(COUNT + kind, n);
  }

  /** The live value, or undefined; an expired record is removed on the way. */
  private async read(key: string): Promise<string | undefined> {
    const item = await this.state.storage.get<Item>(RECORD + key);
    if (!item) return undefined;
    if (item.u > this.now()) return item.v;
    await this.remove(key);
    return undefined;
  }

  private async remove(key: string) {
    if (await this.state.storage.delete(RECORD + key)) await this.count(this.kind(key), -1);
  }

  async get(key: string) { return this.read(key); }

  async put(key: string, value: string, ttlMs: number) {
    const kind = this.kind(key);
    const existed = (await this.read(key)) !== undefined;
    if (!existed && this.budgeted(kind)) {
      const full = async () => ((await this.state.storage.get<number>(COUNT + kind)) ?? 0) >= this.budgets[kind]!;
      if ((await full()) && (await this.sweepKind(kind), await full())) throw new StorageFull();
    }
    await this.state.storage.put<Item>(RECORD + key, { v: value, u: this.now() + Math.max(1, ttlMs) });
    if (!existed) await this.count(kind, 1);
    if ((await this.state.storage.getAlarm()) === null) await this.state.storage.setAlarm(this.now() + SWEEP_MS);
  }

  async delete(key: string) { await this.remove(key); }

  /** Read and delete in one request of this object: no other request runs in between. */
  async take(key: string) {
    const value = await this.read(key);
    if (value !== undefined) await this.remove(key);
    return value;
  }

  /** The per-caller limit, counted inside the object (1.21). A full "hit" kind answers true: the limit is lost, never the service. */
  async hit(key: string, limit: number, windowMs: number) { return this.hitMany(key, limit, windowMs, 1); }

  /** 1.34: [count] requests counted in one request of this object (the receipts of one call). */
  async hitMany(key: string, limit: number, windowMs: number, count: number) {
    const item = await this.state.storage.get<Item>(RECORD + key);
    const t = this.now();
    const live = item && item.u > t;
    const n = (live ? Number(item.v) : 0) + count;
    try {
      await this.put(key, String(n), live ? item.u - t : windowMs);
    } catch (e) {
      if (e instanceof StorageFull) return true;
      throw e;
    }
    return n <= limit;
  }

  /** Removes expired records in batches and comes back while any record is left. */
  async alarm() {
    const t = this.now();
    let start: string | undefined;
    let left = false;
    for (;;) {
      const batch = await this.state.storage.list<Item>({ prefix: RECORD, limit: 1000, ...(start ? { start } : {}) });
      for (const [k, item] of batch) {
        if (k === start) continue;
        if (item.u <= t) await this.remove(k.slice(RECORD.length));
        else left = true;
      }
      if (batch.size < 1000) break;
      start = [...batch.keys()].pop();
    }
    if (left) await this.state.storage.setAlarm(t + SWEEP_MS);
  }

  /** The wire between durableObjectStorage and the object. Never echoes a key or a value in an error. */
  async fetch(request: Request): Promise<Response> {
    let op: { op?: unknown; key?: unknown; value?: unknown; ttlMs?: unknown };
    try { op = (await request.json()) as typeof op; } catch { return new Response(null, { status: 400 }); }
    if (typeof op.key !== "string") return new Response(null, { status: 400 });
    try {
      switch (op.op) {
        case "get": return Response.json({ value: (await this.get(op.key)) ?? null });
        case "take": return Response.json({ value: (await this.take(op.key)) ?? null });
        case "hit": {
          const count = (op as { count?: unknown }).count ?? 1;
          if (typeof op.value !== "number" || typeof op.ttlMs !== "number" || !Number.isInteger(count) || (count as number) < 1 || (count as number) > 1000) return new Response(null, { status: 400 });
          return Response.json({ value: (await this.hitMany(op.key, op.value, op.ttlMs, count as number)) ? "ok" : null });
        }
        case "delete": await this.delete(op.key); return Response.json({});
        case "put":
          if (typeof op.value !== "string" || typeof op.ttlMs !== "number") return new Response(null, { status: 400 });
          await this.put(op.key, op.value, op.ttlMs);
          return Response.json({});
        default: return new Response(null, { status: 400 });
      }
    } catch (e) {
      return new Response(null, { status: e instanceof StorageFull ? 507 : 500 });
    }
  }
}

/** What a Durable Object namespace binding offers (a subset). */
type Namespace = { idFromName(name: string): unknown; get(id: never): { fetch(request: Request): Promise<Response> } };

/** The Storage a product gives createLoginBilling on workerd: every call goes to the one object named [name]. */
export function durableObjectStorage(namespace: Namespace, name = "login-billing"): Storage {
  const call = async (body: Record<string, unknown>): Promise<string | undefined> => {
    const stub = namespace.get(namespace.idFromName(name) as never);
    const res = await stub.fetch(new Request("https://login-billing-storage/", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }));
    if (res.status === 507) throw new StorageFull();
    if (!res.ok) throw new Error("storage");
    const answer = (await res.json()) as { value?: string | null };
    return answer.value ?? undefined;
  };
  return {
    get: (key) => call({ op: "get", key }),
    put: async (key, value, ttlMs) => { await call({ op: "put", key, value, ttlMs }); },
    delete: async (key) => { await call({ op: "delete", key }); },
    take: (key) => call({ op: "take", key }),
    hit: async (key, limit, windowMs) => (await call({ op: "hit", key, value: limit, ttlMs: windowMs })) === "ok",
    hitMany: async (key, limit, windowMs, count) => (await call({ op: "hit", key, value: limit, ttlMs: windowMs, count })) === "ok",
  };
}
