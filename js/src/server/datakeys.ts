// The data key of contract 1.64 section 12.6 (docs/team.md "The data key"), the one implementation under createTeams and createDataSets (12.10).
// An id is a team or a data set: the wrap aad and the record aad carry it where 12.6 says "team". WebCrypto only; nothing is logged.
import { aeadOpen, aeadSeal } from "./aead.js";
import { b64u, fromB64u, utf8 } from "../crypto.js";
import { refuse } from "./errors.js";
import type { KeyWindow } from "./window.js";

const DAY = 86_400_000;
export const zero = (b: Uint8Array) => b.fill(0);

export interface DataKeys { current: number; keys: Map<number, Uint8Array> }
export interface KeyVersions { current: number; versions: number[] }
export interface DkItem { n: number; keyName: string; blob: string; created: number }
/** `rotatePending`: a member was removed and the key is not rotated yet; it is due at once, and the old key is never used again as current. */
export interface DkRec { current: number; items: DkItem[]; rotatePending?: boolean }

export interface DataKeyConfig {
  appId: string;
  win: KeyWindow;
  now: () => number;
  random: (n: number) => Uint8Array;
  rotateDays: number;
  keyCacheSeconds: number;
  /** One at a time per id (the owner's own lock, so that its other writes to the same record are serialized with these). */
  locked: <T>(id: string, f: () => Promise<T>) => Promise<T>;
  /** The id's keys, or undefined (an unknown id is refused by the owner's `missing`). */
  read(id: string): Promise<DkRec | undefined>;
  /** Applies f to the id's keys and keeps the answer, atomically with the owner's record. */
  update(id: string, f: (dk: DkRec) => DkRec | Promise<DkRec>): Promise<void>;
  /** What an unknown id answers (a refusal). */
  missing(): never;
  onRotated?(id: string, n: number): Promise<void> | void;
}

const u32 = (n: number) => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const MAGIC = utf8("lbd1");

export function dataKeys(o: DataKeyConfig) {
  const { appId, win, now } = o;
  const dkAad = (id: string, n: number) => `lbt1/dk|${appId}|${id}|${n}`;
  const dataAad = (id: string, n: number, context: string) => `lbt1/data|${appId}|${id}|${n}|${context}`;
  const cached = new Map<string, { until: number; items: string; data: DataKeys; timer: ReturnType<typeof setTimeout> }>();
  const evict = (id: string) => { const hit = cached.get(id); if (hit) { clearTimeout(hit.timer); for (const k of hit.data.keys.values()) zero(k); cached.delete(id); } };
  // zeroes an idle entry at its TTL (guaranteed on Node; on workerd a timer of a finished request does not fire, and `until` still blocks reuse)
  const expire = (id: string, data: DataKeys) => {
    const timer = setTimeout(() => { if (cached.get(id)?.data === data) evict(id); }, o.keyCacheSeconds * 1000);
    (timer as unknown as { unref?: () => void }).unref?.();
    return timer;
  };
  // counts the changes made here (rotate, retire, delete): a load that one of them overtook is not cached
  const epochs = new Map<string, number>();
  const drop = (id: string) => { epochs.set(id, (epochs.get(id) ?? 0) + 1); evict(id); };

  async function newItem(id: string, n: number): Promise<DkItem> {
    const dk = o.random(32);
    try {
      const keyName = await win.current();
      return { n, keyName, blob: b64u(await win.wrap(keyName, dk, dkAad(id, n))), created: now() };
    } finally { zero(dk); }
  }
  const due = (dk: DkRec) => { const newest = dk.items.find((i) => i.n === dk.current); return !!dk.rotatePending || (!!newest && now() - newest.created > o.rotateDays * DAY); };

  async function load(id: string, dk: DkRec): Promise<DataKeys> {
    const keys = new Map<number, Uint8Array>();
    try { for (const it of dk.items) keys.set(it.n, await win.unwrap(it.keyName, fromB64u(it.blob), dkAad(id, it.n))); } catch (e) { for (const k of keys.values()) zero(k); throw e; }
    return { current: dk.current, keys };
  }

  /** The rotation itself, for a caller that holds the owner's lock. */
  async function rotateHeld(id: string): Promise<number> {
    let next = 0;
    await o.update(id, async (dk) => { next = dk.current + 1; return { current: next, items: [...dk.items, await newItem(id, next)] }; });
    drop(id);
    return next;
  }

  async function rotate(id: string): Promise<number> {
    const n = await o.locked(id, () => rotateHeld(id));
    await o.onRotated?.(id, n);
    return n;
  }

  /** A due rotation, decided again under the lock: many callers that saw it due rotate once. */
  async function rotateIfDue(id: string): Promise<boolean> {
    const n = await o.locked(id, async () => (due((await o.read(id)) ?? o.missing()) ? rotateHeld(id) : undefined));
    if (n !== undefined) await o.onRotated?.(id, n);
    return n !== undefined;
  }

  async function withDataKey<T>(id: string, fn: (k: DataKeys) => T | Promise<T>): Promise<T> {
    let dk = (await o.read(id)) ?? o.missing();
    if (due(dk)) { await rotateIfDue(id); dk = (await o.read(id)) ?? o.missing(); }
    return use(id, dk, fn);
  }

  /** withDataKey for a caller that already holds the owner's lock (it must not take it again): a due rotation runs inline and is told to `rotated`, which the caller reports after it leaves the lock. */
  async function withDataKeyHeld<T>(id: string, fn: (k: DataKeys) => T | Promise<T>, rotated?: (n: number) => void): Promise<T> {
    let dk = (await o.read(id)) ?? o.missing();
    if (due(dk)) { rotated?.(await rotateHeld(id)); dk = (await o.read(id)) ?? o.missing(); }
    return use(id, dk, fn);
  }

  /**
   * `dk` is the record just read: a cached entry is used only for the same current version and the same wrapped items, with no rotation owed. Version numbers alone
   * would not do: a data set deleted and made again starts at 1 once more. A rotation elsewhere, or one that overtook a load, is seen the same way.
   */
  async function use<T>(id: string, dk: DkRec, fn: (k: DataKeys) => T | Promise<T>): Promise<T> {
    const hit = cached.get(id);
    const items = dk.items.map((i) => `${i.n}:${i.keyName}:${i.blob}`).join("|");
    let data = hit && hit.until > now() && !dk.rotatePending && hit.data.current === dk.current && hit.items === items ? hit.data : undefined;
    if (!data) {
      evict(id);
      const epoch = epochs.get(id);
      data = await load(id, dk);
      // an overtaken load is not cached, and an entry that appeared while it loaded stays
      if (o.keyCacheSeconds > 0 && epochs.get(id) === epoch && !cached.has(id)) cached.set(id, { until: now() + o.keyCacheSeconds * 1000, items, data, timer: expire(id, data) });
    }
    // the cache's bytes are its own: each use gets a copy (taken before any await), so a drop never zeroes a key in use
    const mine: DataKeys = cached.get(id)?.data === data ? { current: data.current, keys: new Map([...data.keys].map(([n, k]) => [n, new Uint8Array(k)])) } : data;
    try { return await fn(mine); } finally { for (const k of mine.keys.values()) zero(k); }
  }

  const seal = (id: string, context: string, plain: Uint8Array) => withDataKey(id, async ({ current, keys }) => {
    const blob = await aeadSeal(keys.get(current)!, dataAad(id, current, context), plain);
    const out = new Uint8Array(8 + blob.length);
    out.set(MAGIC, 0); out.set(u32(current), 4); out.set(blob, 8);
    return out;
  });
  const open = (id: string, context: string, record: Uint8Array) => withDataKey(id, async ({ keys }) => {
    if (record.length < 8 + 28 || !MAGIC.every((b, i) => record[i] === b)) return refuse("bad_request");
    const n = ((record[4]! << 24) | (record[5]! << 16) | (record[6]! << 8) | record[7]!) >>> 0;
    const key = keys.get(n) ?? refuse("bad_request");
    try { return await aeadOpen(key, dataAad(id, n, context), record.subarray(8)); } catch { return refuse("bad_request"); }
  });
  const reseal = async (id: string, context: string, record: Uint8Array) => { const plain = await open(id, context, record); try { return await seal(id, context, plain); } finally { zero(plain); } };

  /** The stored version numbers, oldest first: no window call, no rotation, the cache is not touched. */
  const keyVersions = async (id: string): Promise<KeyVersions> => {
    const dk = (await o.read(id)) ?? o.missing();
    return { current: dk.current, versions: dk.items.map((i) => i.n) };
  };

  async function retire(id: string, n: number): Promise<void> {
    await o.locked(id, async () => {
      await o.update(id, (dk) => dk.current === n ? refuse("not_allowed") : { ...dk, items: dk.items.filter((i) => i.n !== n) });
      drop(id);
    });
  }

  /** Moves the id's items wrapped under key name `from` to `to`; answers how many it moved. Resumable: an item already under `to` is left. */
  function rewrap(id: string, from: string, to: string): Promise<number> {
    return o.locked(id, async () => {
      if (!(await o.read(id))) return 0; // deleted since it was listed
      let moved = 0;
      await o.update(id, async (dk) => {
        const items: DkItem[] = [];
        for (const it of dk.items) {
          if (it.keyName !== from) { items.push(it); continue; }
          const plain = await win.unwrap(from, fromB64u(it.blob), dkAad(id, it.n));
          try { items.push({ ...it, keyName: to, blob: b64u(await win.wrap(to, plain, dkAad(id, it.n))) }); moved++; } finally { zero(plain); }
        }
        return moved ? { ...dk, items } : dk;
      });
      return moved;
    });
  }

  return { newItem, due, rotate, rotateIfDue, withDataKey, withDataKeyHeld, seal, open, reseal, retire, rewrap, drop, keyVersions };
}
