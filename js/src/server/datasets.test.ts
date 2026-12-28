import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createDataSets, keyWindow, MemoryTeamStore } from "./index.js";
import { brokerWindow } from "../window-broker/index.js";

const APP = "dev.example.app";
const T0 = 1_795_000_000_000;
const DAY = 86_400_000;
const bytes = (s: string) => new Uint8Array(Buffer.from(s));
const text = (b: Uint8Array) => Buffer.from(b).toString();

function setup(o: { rotateDays?: number; keyCacheSeconds?: number } = {}) {
  const clock = { t: T0 };
  const now = () => clock.t;
  const store = new MemoryTeamStore(now);
  const keys = { k1: new Uint8Array(32).fill(1), k2: new Uint8Array(32).fill(2) };
  const win = keyWindow({ keys, current: "k1" });
  const sets = createDataSets({ appId: APP, store, window: win, now, ...o });
  return { clock, store, keys, win, sets };
}

test("seal and open round trip; the first seal makes the set (lbd1, DK_1); a wrong set or context is refused", async () => {
  const s = setup();
  const rec = await s.sets.seal("acct-1", "row-1", bytes("secret data"));
  assert.equal(Buffer.from(rec.subarray(0, 4)).toString(), "lbd1"); assert.equal(rec[7], 1);
  assert.equal(text(await s.sets.open("acct-1", "row-1", rec)), "secret data");
  await assert.rejects(s.sets.open("acct-1", "row-2", rec), (e: any) => e.code === "bad_request", "the context is bound");
  await s.sets.seal("acct-2", "row-1", bytes("x"));
  await assert.rejects(s.sets.open("acct-2", "row-1", rec), (e: any) => e.code === "bad_request", "the set is bound");
  assert.deepEqual([...s.store.records("")].map(([k]) => k).sort(), ["dset:acct-1", "dset:acct-2"], "one record per set, nothing else");
});

test("a set that does not exist: open, reseal, rotate, retire answer not_found and create nothing; deleteSet leaves it alone; the id is 1 to 128 characters", async () => {
  const s = setup();
  for (const f of [() => s.sets.open("no", "c", new Uint8Array(40)), () => s.sets.reseal("no", "c", new Uint8Array(40)), () => s.sets.rotate("no"), () => s.sets.retire("no", 1), () => s.sets.withDataKey("no", () => 1)])
    await assert.rejects(f(), (e: any) => e.code === "not_found");
  await s.sets.deleteSet("no");
  assert.equal([...s.store.records("")].length, 0);
  for (const bad of ["", "x".repeat(129)]) await assert.rejects(s.sets.seal(bad, "c", bytes("x")), (e: any) => e.code === "bad_request");
  await s.sets.seal("x".repeat(128), "c", bytes("x"));
});

test("two first seals at once make one DK_1", async () => {
  const s = setup();
  const [a, b] = await Promise.all([s.sets.seal("a", "c", bytes("1")), s.sets.seal("a", "c", bytes("2"))]);
  assert.equal(a[7], 1); assert.equal(b[7], 1);
  assert.equal(text(await s.sets.open("a", "c", a)), "1"); assert.equal(text(await s.sets.open("a", "c", b)), "2");
  assert.equal(((s.store.record("dset:a") as any).dk.items as unknown[]).length, 1);
});

test("rotate, reseal and retire: the old version opens until retired; the current one is not retired", async () => {
  const s = setup();
  const rec1 = await s.sets.seal("a", "c", bytes("v"));
  assert.equal(await s.sets.rotate("a"), 2);
  const rec2 = await s.sets.seal("a", "c", bytes("v"));
  assert.equal(rec2[7], 2);
  assert.equal(text(await s.sets.open("a", "c", rec1)), "v");
  assert.equal((await s.sets.reseal("a", "c", rec1))[7], 2);
  await s.sets.retire("a", 1);
  await assert.rejects(s.sets.open("a", "c", rec1), (e: any) => e.code === "bad_request");
  await assert.rejects(s.sets.retire("a", 2), (e: any) => e.code === "not_allowed");
});

test("rotation is lazy after rotateDays; sweep rotates only the due sets and answers { rotated }", async () => {
  const s = setup({ rotateDays: 30 });
  await s.sets.seal("old", "c", bytes("x"));
  s.clock.t += 20 * DAY;
  await s.sets.seal("young", "c", bytes("x"));
  s.clock.t += 11 * DAY; // old is 31 days, young 11
  assert.deepEqual(await s.sets.sweep(), { rotated: 1 });
  assert.equal((s.store.record("dset:old") as any).dk.current, 2);
  assert.equal((s.store.record("dset:young") as any).dk.current, 1);
  assert.deepEqual(await s.sets.sweep(), { rotated: 0 });
  s.clock.t += 30 * DAY;
  assert.equal((await s.sets.seal("young", "c", bytes("x")))[7], 2, "rotated at the first use after the days passed");
});

test("withDataKey zeroes what it unwrapped; keyCacheSeconds keeps it that long and no longer", async () => {
  const s = setup();
  await s.sets.seal("a", "c", bytes("x"));
  let held: Uint8Array | undefined;
  await s.sets.withDataKey("a", ({ current, keys }) => { held = keys.get(current); assert.equal(held!.length, 32); assert.ok(held!.some((b) => b !== 0)); });
  assert.ok(held!.every((b) => b === 0), "zeroed after use");
  const c = setup({ keyCacheSeconds: 5 });
  const unwrap = c.win.unwrap.bind(c.win);
  const unwrapped: Uint8Array[] = [];
  c.win.unwrap = async (n, b, a) => { const k = await unwrap(n, b, a); unwrapped.push(k); return k; };
  await c.sets.seal("a", "c", bytes("x"));
  await c.sets.withDataKey("a", ({ current, keys }) => { held = keys.get(current); });
  assert.ok(held!.every((b) => b === 0), "the use's copy is zeroed after use");
  const cached = unwrapped.at(-1)!;
  await c.sets.withDataKey("a", () => undefined);
  assert.equal(unwrapped.length, 1);
  assert.ok(cached.some((b) => b !== 0), "still held in the cache");
  c.clock.t += 6000;
  await c.sets.withDataKey("a", () => undefined);
  assert.equal(unwrapped.length, 2);
  assert.ok(cached.every((b) => b === 0), "zeroed when the cache is dropped");
});

test("rewrapAll moves every wrapped item to the new key, resumes after a failure and is idempotent", async () => {
  const s = setup();
  const rec = await s.sets.seal("a", "c", bytes("9"));
  await s.sets.seal("b", "c", bytes("9"));
  await s.sets.rotate("b");
  const win2 = keyWindow({ keys: s.keys, current: "k2" });
  let calls = 0;
  const flaky = { ...win2, wrap: async (n: string, d: Uint8Array, a: string) => { if (++calls === 2) throw new Error("boom"); return win2.wrap(n, d, a); } };
  const base = { appId: APP, store: s.store, now: () => s.clock.t };
  await assert.rejects(createDataSets({ ...base, window: flaky }).rewrapAll("k1", "k2"));
  const sets2 = createDataSets({ ...base, window: win2 });
  const done = await sets2.rewrapAll("k1", "k2");
  assert.equal(done.remaining, 0);
  assert.deepEqual(await sets2.rewrapAll("k1", "k2"), { rewrapped: 0, remaining: 0 });
  for (const [, r] of s.store.records("dset:")) for (const i of (r as any).dk.items) assert.equal(i.keyName, "k2");
  assert.equal(text(await sets2.open("a", "c", rec)), "9");
});

test("deleteSet removes the set's keys and nothing else; its records no longer open; a new seal starts at DK_1", async () => {
  const s = setup();
  const rec = await s.sets.seal("a", "c", bytes("x"));
  await s.sets.seal("b", "c", bytes("y"));
  await s.sets.deleteSet("a");
  assert.deepEqual([...s.store.records("")].map(([k]) => k), ["dset:b"]);
  await assert.rejects(s.sets.open("a", "c", rec), (e: any) => e.code === "not_found");
  assert.equal((await s.sets.seal("a", "c", bytes("z")))[7], 1);
});

test("the store of a product: put and remove only, the empty set and delete ignored (a store that is not a TeamStore)", async () => {
  const m = new Map<string, unknown>();
  const store = {
    record: (k: string) => m.get(k),
    records: (p: string) => [...m].filter(([k]) => k.startsWith(p)),
    write: (ops: any) => { for (const [k, v] of ops.put ?? []) m.set(k, structuredClone(v)); for (const k of ops.remove ?? []) m.delete(k); },
  };
  const sets = createDataSets({ appId: APP, store: store as any, window: keyWindow({ keys: { k1: new Uint8Array(32).fill(1) }, current: "k1" }) });
  const rec = await sets.seal("a", "c", bytes("x"));
  assert.equal(text(await sets.open("a", "c", rec)), "x");
  await sets.deleteSet("a");
  assert.equal(m.size, 0);
});

test("a down window fails the call with its code and writes nothing; brokerWindow works as the window", async () => {
  const s = setup();
  const down = { current: () => "k1", wrap: async () => { throw Object.assign(new Error("x"), { code: "window_unavailable", status: 503 }); }, unwrap: async () => { throw new Error("x"); } };
  await assert.rejects(createDataSets({ appId: APP, store: s.store, window: down as any }).seal("a", "c", bytes("x")), (e: any) => e.code === "window_unavailable");
  assert.equal([...s.store.records("")].length, 0);
  // a fake broker that wraps by xor 0x5a, one JSON line each way
  const dir = mkdtempSync(join(tmpdir(), "lb-ds-"));
  const path = join(dir, "s.sock");
  const server = createServer((c) => {
    let buf = "";
    c.on("data", (d) => {
      buf += d.toString();
      if (!buf.includes("\n")) return;
      const req = JSON.parse(buf.split("\n")[0]!);
      const out = Buffer.from(Buffer.from(req.data, "base64").map((b) => b ^ 0x5a));
      c.end(JSON.stringify({ outcome: "granted", data: out.toString("base64") }) + "\n");
    });
  });
  await new Promise<void>((r) => server.listen(path, r));
  try {
    const sets = createDataSets({ appId: APP, store: s.store, window: brokerWindow({ socket: path, name: "master-v1" }) });
    const rec = await sets.seal("a", "c", bytes("via broker"));
    assert.equal(text(await sets.open("a", "c", rec)), "via broker");
    assert.equal((s.store.record("dset:a") as any).dk.items[0].keyName, "master-v1");
  } finally { server.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("F5: many uses on rotation day, or with a rotation owed, rotate exactly once", async () => {
  const s = setup();
  await s.sets.seal("a", "c", bytes("v"));
  const dk = () => (s.store.record("dset:a") as any).dk;
  s.clock.t += 31 * DAY;
  await Promise.all(Array.from({ length: 50 }, () => s.sets.withDataKey("a", () => 1)));
  assert.equal(dk().current, 2); assert.equal(dk().items.length, 2);
  await s.store.write({ set: [], delete: [], put: [["dset:a", { ...(s.store.record("dset:a") as any), dk: { ...dk(), rotatePending: true } }]] });
  await Promise.all(Array.from({ length: 50 }, () => s.sets.withDataKey("a", () => 1)));
  assert.equal(dk().current, 3); assert.equal(dk().items.length, 3); assert.ok(!dk().rotatePending);
  assert.equal(await s.sets.rotate("a"), 4, "an explicit rotate is unconditional");
});

test("F12: a cached key is not zeroed under a running use; each use's copy is zeroed when it ends", async () => {
  const s = setup({ keyCacheSeconds: 1 });
  await s.sets.seal("a", "c", bytes("v"));
  const live = (k: Uint8Array) => k.some((b) => b !== 0);
  for (const disturb of [
    async () => { s.clock.t += 2000; await s.sets.withDataKey("a", () => 1); }, // expiry
    async () => { await s.sets.rotate("a"); },
    async () => { const { current } = (s.store.record("dset:a") as any).dk; await s.sets.retire("a", current - 1); },
  ]) {
    let held: Uint8Array | undefined;
    await s.sets.withDataKey("a", async ({ current, keys }) => {
      held = keys.get(current)!;
      const before = Buffer.from(held).toString("hex");
      await disturb();
      assert.equal(Buffer.from(held).toString("hex"), before);
      assert.ok(live(held));
    });
    assert.ok(!live(held!), "zeroed after the use");
  }
  let thrown: Uint8Array | undefined;
  await assert.rejects(s.sets.withDataKey("a", ({ current, keys }) => { thrown = keys.get(current)!; throw new Error("x"); }));
  assert.ok(!live(thrown!), "zeroed after a throw");
});

// ---- t5i S2b: a set deleted and made again starts at version 1 once more

test("a cached data key of a deleted set is never used for the set made again (another instance)", async () => {
  const s = setup();
  const make = () => createDataSets({ appId: APP, store: s.store, window: s.win, now: () => s.clock.t, keyCacheSeconds: 600 });
  const a = make(), b = make();
  await a.seal("u", "c", bytes("old"));
  await b.seal("u", "c", bytes("old"));
  await a.deleteSet("u");
  const first = await a.seal("u", "c", bytes("after"));
  s.clock.t += 60_000;
  const second = await b.seal("u", "c", bytes("from b"));
  assert.equal(text(await a.open("u", "c", second)), "from b");
  assert.equal(text(await b.open("u", "c", first)), "after");
  s.clock.t += 700_000;
  assert.equal(text(await make().open("u", "c", second)), "from b");
});

test("a load that a delete overtook does not put the deleted set's key over the new set's", async () => {
  const s = setup();
  const old = await s.sets.seal("u", "c", bytes("old"));
  let release = () => {}, reach = () => {}, held = false;
  const reached = new Promise<void>((r) => { reach = r; }), gate = new Promise<void>((r) => { release = r; });
  const window = { ...s.win, unwrap: async (n: string, b: Uint8Array, a: string) => { if (!held) { held = true; reach(); await gate; } return s.win.unwrap(n, b, a); } };
  const sets = createDataSets({ appId: APP, store: s.store, window, now: () => s.clock.t, keyCacheSeconds: 600 });
  const opening = sets.open("u", "c", old);
  await reached;
  await sets.deleteSet("u");
  const first = await sets.seal("u", "c", bytes("one"));
  release();
  await opening;
  const second = await sets.seal("u", "c", bytes("two"));
  const fresh = createDataSets({ appId: APP, store: s.store, window: s.win, now: () => s.clock.t });
  assert.equal(text(await fresh.open("u", "c", first)), "one");
  assert.equal(text(await fresh.open("u", "c", second)), "two");
});

test("a set deleted at version 3 and made again: the new set's key is cached, also past a load of the old one still under way", async () => {
  const s = setup();
  let unwraps = 0, held: Promise<void> | undefined, reach = () => {};
  const window = { ...s.win, unwrap: async (n: string, b: Uint8Array, a: string) => { unwraps++; const wait = held; held = undefined; if (wait) { reach(); await wait; } return s.win.unwrap(n, b, a); } };
  const sets = createDataSets({ appId: APP, store: s.store, window, now: () => s.clock.t, keyCacheSeconds: 600 });
  await s.sets.seal("u", "c", bytes("old"));
  await s.sets.rotate("u");
  await s.sets.rotate("u");
  let release = () => {};
  const reached = new Promise<void>((r) => { reach = r; });
  held = new Promise<void>((r) => { release = r; });
  const loading = sets.seal("u", "c", bytes("under way")); // loads the set at version 3
  await reached;
  await sets.deleteSet("u");
  assert.equal((await sets.seal("u", "c", bytes("one")))[7], 1);
  release();
  await loading;
  const before = unwraps;
  const rec = await sets.seal("u", "c", bytes("two"));
  assert.equal(unwraps, before, "served from the new set's cache entry");
  assert.equal(text(await s.sets.open("u", "c", rec)), "two");
});

test("keyVersions of a set reads the numbers without the window; unknown and ill-formed sets are refused", async () => {
  const s = setup();
  await s.sets.seal("a", "c", bytes("x"));
  await s.sets.rotate("a");
  await s.sets.retire("a", 1);
  await s.sets.rotate("a");
  s.win.unwrap = s.win.wrap = async () => { throw new Error("the window must not be asked"); };
  assert.deepEqual(await s.sets.keyVersions("a"), { current: 3, versions: [2, 3] });
  await assert.rejects(s.sets.keyVersions("no"), (e: any) => e.code === "not_found");
  await assert.rejects(s.sets.keyVersions(""), (e: any) => e.code === "bad_request");
});
