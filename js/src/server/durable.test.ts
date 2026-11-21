import { test } from "node:test";
import assert from "node:assert/strict";
import { LoginBillingStorageObject, durableObjectStorage, DEFAULT_BUDGETS } from "./durable.js";
import { StorageFull } from "./storage.js";

/** A Map standing in for Durable Object storage (sorted list, one alarm). */
function fakeState() {
  const m = new Map<string, unknown>();
  let alarm: number | null = null;
  return {
    m,
    get alarmAt() { return alarm; },
    storage: {
      get: async <T>(k: string) => m.get(k) as T | undefined,
      put: async <T>(k: string, v: T) => { m.set(k, structuredClone(v)); },
      delete: async (k: string) => m.delete(k),
      list: async <T>(o: { prefix?: string; start?: string; limit?: number } = {}) => {
        const keys = [...m.keys()].filter((k) => k.startsWith(o.prefix ?? "") && (!o.start || k >= o.start)).sort().slice(0, o.limit ?? Infinity);
        return new Map(keys.map((k) => [k, m.get(k) as T]));
      },
      getAlarm: async () => alarm,
      setAlarm: async (t: number) => { alarm = t; },
    },
  };
}

class Small extends LoginBillingStorageObject {
  budgets = { ...DEFAULT_BUDGETS, nonce: 2 };
  clock = 1_000_000;
  constructor(state: ReturnType<typeof fakeState>) { super(state); this.now = () => this.clock; }
}

test("durable storage: a full kind refuses only that kind; refused ids and notBefore have no budget", async () => {
  const o = new Small(fakeState());
  await o.put("nonce:a", "1", 60_000);
  await o.put("nonce:b", "1", 60_000);
  await assert.rejects(o.put("nonce:c", "1", 60_000), StorageFull);
  await o.put("nonce:a", "2", 60_000); // overwriting is not a new record
  await o.put("slot:x", "s", 60_000);
  for (let i = 0; i < 50; i++) await o.put("refused:" + i, "1", 60_000);
  assert.equal(await o.get("refused:49"), "1");
});

test("durable storage: take is one use; expiry; the alarm sweeps and frees the budget", async () => {
  const st = fakeState();
  const o = new Small(st);
  await o.put("nonce:a", "1", 1000);
  assert.equal(await o.take("nonce:a"), "1");
  assert.equal(await o.take("nonce:a"), undefined);
  await o.put("nonce:b", "1", 1000);
  await o.put("nonce:c", "1", 1000);
  assert.ok(st.alarmAt !== null, "an alarm is set while records exist");
  o.clock += 2000;
  assert.equal(await o.get("nonce:b"), undefined, "expired");
  await o.alarm();
  await o.put("nonce:d", "1", 1000); // the sweep freed the budget
  await o.put("nonce:e", "1", 1000);
  await assert.rejects(o.put("nonce:f", "1", 1000), StorageFull);
});

test("durable storage: durableObjectStorage speaks to the object by fetch; a full kind is StorageFull for the library", async () => {
  const o = new Small(fakeState());
  const ns = { idFromName: (n: string) => n, get: () => ({ fetch: (r: Request) => o.fetch(r) }) };
  const s = durableObjectStorage(ns);
  await s.put("nonce:a", "v", 60_000);
  assert.equal(await s.get("nonce:a"), "v");
  assert.equal(await s.take("nonce:a"), "v");
  assert.equal(await s.get("nonce:a"), undefined);
  await s.put("nonce:b", "v", 60_000);
  await s.put("nonce:c", "v", 60_000);
  await assert.rejects(s.put("nonce:d", "v", 60_000), StorageFull);
  await s.delete("nonce:b");
  await s.put("nonce:d", "v", 60_000);
});

test("durable storage 1.21: hit counts inside the object; a full hit kind lets the request through", async () => {
  class Tiny extends Small { budgets = { ...DEFAULT_BUDGETS, nonce: 2, hit: 1 }; }
  const o = new Tiny(fakeState());
  const ns = { idFromName: (n: string) => n, get: () => ({ fetch: (r: Request) => o.fetch(r) }) };
  const s = durableObjectStorage(ns);
  assert.deepEqual([await s.hit("hit:a", 2, 60_000), await s.hit("hit:a", 2, 60_000), await s.hit("hit:a", 2, 60_000)], [true, true, false]);
  assert.equal(await s.hit("hit:b", 1, 60_000), true, "no room for another counter: the limit is lost, never the service");
});
