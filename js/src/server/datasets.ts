// Data sets without teams (contract 1.64 section 12.10, docs/team.md "Data sets without teams"): the data key of 12.6 for a product that only encrypts its own data at rest on its server.
// The scheme is datakeys.ts, the same code createTeams uses; the set id stands where a team id would. No device ever gets a key from here. Nothing is logged.
import { randomBytes } from "../crypto.js";
import { dataKeys, type DataKeys, type DkRec, type KeyVersions } from "./datakeys.js";
import { refuse } from "./errors.js";
import type { TeamStore } from "./teamstore.js";
import type { KeyWindow } from "./window.js";

/** record, records and write of a TeamStore (which satisfies it); one `dset:<set>` record per set, written with empty `set` and `delete` and `put`/`remove`; atomic. */
export type DataSetStore = Pick<TeamStore, "record" | "records" | "write">;

export interface DataSetsConfig {
  appId: string;
  store: DataSetStore;
  window: KeyWindow;
  /** A data key is rotated at the first use (or sweep) after this many days. Default 30. */
  rotateDays?: number;
  /** Seconds the unwrapped keys may stay in memory between calls (default 0, at most 600). */
  keyCacheSeconds?: number;
  now?: () => number;
  random?: (n: number) => Uint8Array;
}

export interface DataSets {
  withDataKey<T>(set: string, fn: (keys: DataKeys) => T | Promise<T>): Promise<T>;
  /** The set's key version numbers, without unwrapping anything (not_found for an unknown set). */
  keyVersions(set: string): Promise<KeyVersions>;
  /** The first seal of a set makes it (DK_1). */
  seal(set: string, context: string, plain: Uint8Array): Promise<Uint8Array>;
  open(set: string, context: string, record: Uint8Array): Promise<Uint8Array>;
  reseal(set: string, context: string, record: Uint8Array): Promise<Uint8Array>;
  rotate(set: string): Promise<number>;
  retire(set: string, n: number): Promise<void>;
  rewrapAll(from: string, to: string): Promise<{ rewrapped: number; remaining: number }>;
  /** Rotates the sets past rotateDays; nothing else. */
  sweep(): Promise<{ rotated: number }>;
  /** Removes the set's keys (the product deletes its own records); an unknown set is left alone. */
  deleteSet(set: string): Promise<void>;
}

interface SetRec { set: string; dk: DkRec; created: number }
const PREFIX = "dset:";

export function createDataSets(config: DataSetsConfig): DataSets {
  const { appId, store, window: win } = config;
  const now = config.now ?? Date.now;
  const random = config.random ?? randomBytes;
  const get = async (set: string) => (await store.record(PREFIX + set)) as SetRec | undefined;
  const put = (set: string, rec: SetRec) => store.write({ set: [], delete: [], put: [[PREFIX + set, rec]] });
  const locks = new Map<string, Promise<unknown>>();
  const locked = <T>(set: string, f: () => Promise<T>): Promise<T> => {
    const run = (locks.get(set) ?? Promise.resolve()).then(f, f);
    locks.set(set, run.catch(() => undefined));
    return run;
  };
  const dkc = dataKeys({
    appId, win, now, random, rotateDays: config.rotateDays ?? 30, keyCacheSeconds: Math.min(Math.max(config.keyCacheSeconds ?? 0, 0), 600), locked,
    read: async (set) => (await get(set))?.dk,
    update: async (set, f) => { const rec = (await get(set)) ?? refuse("not_found"); const dk = await f(rec.dk); if (dk !== rec.dk) await put(set, { ...rec, dk }); },
    missing: () => refuse("not_found"),
  });
  const id = (set: string) => { if (typeof set !== "string" || set.length < 1 || set.length > 128) refuse("bad_request"); return set; };

  const seal = async (set: string, context: string, plain: Uint8Array) => {
    id(set);
    if (!(await get(set))) await locked(set, async () => { if (!(await get(set))) await put(set, { set, dk: { current: 1, items: [await dkc.newItem(set, 1)] }, created: now() }); });
    return dkc.seal(set, context, plain);
  };

  return {
    withDataKey: (set, fn) => dkc.withDataKey(id(set), fn),
    keyVersions: async (set) => dkc.keyVersions(id(set)),
    seal,
    open: (set, context, record) => dkc.open(id(set), context, record),
    reseal: (set, context, record) => dkc.reseal(id(set), context, record),
    rotate: (set) => dkc.rotate(id(set)),
    retire: (set, n) => dkc.retire(id(set), n),
    async rewrapAll(from, to) {
      let rewrapped = 0, remaining = 0;
      for (const [, r] of (await store.records(PREFIX)) as [string, SetRec][]) rewrapped += await dkc.rewrap(r.set, from, to);
      for (const [, r] of (await store.records(PREFIX)) as [string, SetRec][]) remaining += r.dk.items.filter((i) => i.keyName === from).length;
      return { rewrapped, remaining };
    },
    async sweep() {
      let rotated = 0;
      for (const [, r] of (await store.records(PREFIX)) as [string, SetRec][]) if (dkc.due(r.dk)) { await dkc.rotate(r.set); rotated++; }
      return { rotated };
    },
    deleteSet: (set) => locked(id(set), async () => { await store.write({ set: [], delete: [], remove: [PREFIX + set] }); dkc.drop(set); }),
  };
}
