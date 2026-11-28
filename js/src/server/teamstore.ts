// The product's store of the team model (docs/team.md "Store records"): keyholes and team records in one atomic, serialized write.
import { MemoryKeyholeStore, type KeyholeOps, type KeyholeStore } from "./keyholes.js";

type Maybe<T> = T | Promise<T>;

export type TeamOps = KeyholeOps & { put?: [string, unknown][]; remove?: string[] };

export interface TeamStore extends KeyholeStore {
  record(key: string): Maybe<unknown | undefined>;
  /** Every [key, value] whose key starts with prefix. */
  records(prefix: string): Maybe<[string, unknown][]>;
  /** Applies all of its ops or none: deletes and removes first, then sets and puts. */
  write(ops: TeamOps): Maybe<void>;
}

/** For tests only: it does not serialize concurrent requests, which a product's store must. Values are kept as JSON text so that nothing is shared with the caller. */
export class MemoryTeamStore extends MemoryKeyholeStore implements TeamStore {
  private recs = new Map<string, string>();
  record(key: string): unknown | undefined { const v = this.recs.get(key); return v === undefined ? undefined : JSON.parse(v); }
  records(prefix: string): [string, unknown][] { return [...this.recs].filter(([k]) => k.startsWith(prefix)).map(([k, v]) => [k, JSON.parse(v)]); }
  override write(ops: TeamOps): void {
    super.write(ops);
    for (const k of ops.remove ?? []) this.recs.delete(k);
    for (const [k, v] of ops.put ?? []) this.recs.set(k, JSON.stringify(v));
  }
}
