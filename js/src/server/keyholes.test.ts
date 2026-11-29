import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import { createKeyholes, MemoryKeyholeStore, KeyholeError, type KeyholeEvent, type KeyholeRole, type KeyholeRequest, type KeyholeStore } from "./index.js";

const V = JSON.parse(readFileSync(new URL("../../../vectors/keyholes/cases.json", import.meta.url), "utf8"));
const APP: string = V.appId;
const ORIGIN = "https://api.example.com";
const T0 = 1_795_000_000_000;

interface Dev { priv: KeyObject; pub: string }
const devs = new Map<string, Dev>(); // every device made here, so that a browser's consent can be signed for an add's key
const b64u = (b: Buffer | Uint8Array) => Buffer.from(b).toString("base64url");
function fromD(d: string): Dev {
  const pkcs8 = Buffer.concat([Buffer.from("3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420", "hex"), Buffer.from(d, "base64url")]);
  const priv = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  return known({ priv, pub: pubOf(priv) });
}
function pubOf(priv: KeyObject): string {
  const jwk = createPublicKey(priv).export({ format: "jwk" });
  return b64u(Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]));
}
const known = (d: Dev): Dev => (devs.set(d.pub, d), d);
const fresh = (): Dev => { const priv = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey; return known({ priv, pub: pubOf(priv) }); };
// 1.48 K3: every part signs with low s; twin(s) is the high-s form of the same signature.
const N = BigInt("0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
const withS = (b: Buffer, s: bigint) => Buffer.concat([b.subarray(0, 32), Buffer.from(s.toString(16).padStart(64, "0"), "hex")]);
const sOf = (b: Buffer) => BigInt("0x" + b.subarray(32).toString("hex"));
const lowS = (b: Buffer) => (sOf(b) > N / 2n ? withS(b, N - sOf(b)) : b);
const twin = (s: string) => { const b = Buffer.from(s, "base64url"); return b64u(withS(b, N - sOf(b))); };
const sig = (d: Dev, text: string) => b64u(lowS(sign("sha256", Buffer.from(text, "utf8"), { key: d.priv, dsaEncoding: "ieee-p1363" })));
const bodyBytes = (b: unknown) => new Uint8Array(Buffer.from(typeof b === "string" ? b : JSON.stringify(b), "utf8"));

function reqText(k: string, method: string, path: string, body: Uint8Array, origin: string, t: number, n: string) {
  return ["lbk1", "req", APP, k, method.toUpperCase(), path, b64u(createHash("sha256").update(body).digest()), origin, String(t), n].join("\n");
}
interface SignOpts { t?: number; n?: string; signedPath?: string; signedOrigin?: string }
function signedReq(d: Dev, method: string, path: string, body: unknown, at: number, o: SignOpts = {}): KeyholeRequest {
  const bytes = bodyBytes(body);
  const t = o.t ?? at, n = o.n ?? b64u(randomBytes(16));
  const s = sig(d, reqText(d.pub, method, o.signedPath ?? path, bytes, o.signedOrigin ?? ORIGIN, t, n));
  return { method, path, headers: { "Login-Billing-Key": `v1 k=${d.pub} t=${t} n=${n} s=${s}` }, body: bytes };
}
const addText = (a: { key: string; role: string; issued: number; signer: string }) => ["lbk1", "add", APP, a.key, a.role, String(a.issued), a.signer].join("\n");
function makeAdd(signer: Dev, key: string, role: "parent" | "child", issued: number) {
  const a = { key, role, issued, signer: signer.pub };
  return { ...a, s: sig(signer, addText(a)) };
}

// 1.59: the browser's own consent for the add's key: signed by that key over lbk1/admit-consent/<appId>/<key>/<id>/<exp>.
const consentFor = (d: Dev, id: string, exp: number, app = APP) => ({ id, exp, s: sig(d, ["lbk1/admit-consent", app, d.pub, id, String(exp)].join("/")) });
const rid = () => b64u(randomBytes(16));

function setup() {
  const clock = { t: T0 };
  const now = () => clock.t;
  const store = new MemoryKeyholeStore(now);
  const events: KeyholeEvent[] = [];
  let ids = 0;
  const kh = createKeyholes({ appId: APP, origin: ORIGIN, store, now, onEvent: (e) => { events.push(e); }, random: (n) => new Uint8Array(n).fill(++ids) });
  const call = async (d: Dev, route: string, body: unknown = {}, o: SignOpts = {}) => {
    // an admit that names no consent gets the add key's own valid one (when that key was made here); pass `consent` (even null) to send exactly that
    const b = body as { add?: { key?: string }; consent?: unknown };
    if (route === "admit" && b.add && !("consent" in b) && devs.has(b.add.key!)) body = { ...b, consent: consentFor(devs.get(b.add.key!)!, rid(), clock.t + 600_000) };
    const r = await kh.handle(signedReq(d, "POST", "/p/keys/" + route, body, clock.t, o));
    return { status: r.status, body: (await r.json()) as Record<string, unknown> };
  };
  return { clock, store, events, kh, call };
}
const parent = fromD(V.keys.parent.d), child = fromD(V.keys.child.d), stranger = fromD(V.keys.stranger.d);

// ---- vectors

test("vectors: the signed text rebuilds byte for byte, s verifies, tampered texts and signatures are refused", async () => {
  assert.equal(parent.pub, V.keys.parent.pub);
  const dev = (k: string) => [parent, child, stranger].find((d) => d.pub === k)!;
  for (const r of V.requests) {
    const body = new Uint8Array(Buffer.from(r.body, "utf8"));
    assert.equal(reqText(r.k, r.method, r.path, body, r.origin, r.t, r.n), r.text, r.name);
    assert.equal(r.header, `v1 k=${r.k} t=${r.t} n=${r.n} s=${r.s}`);
    const st = new MemoryKeyholeStore(() => r.t);
    st.write({ set: [[r.k, { entry: "E", role: "child" }]], delete: [] });
    const mk = (origin: string) => createKeyholes({ appId: APP, origin, store: st, now: () => r.t });
    const req = (header: string): KeyholeRequest => ({ method: r.method, path: r.path, headers: new Headers({ "login-billing-key": header }), body });
    assert.deepEqual(await mk(r.origin).verify(req(r.header)), { entry: "E", key: r.k, role: "child" }, r.name);
    // the same signature does not verify for another path, another origin or a tampered s
    const bad = async (kh: ReturnType<typeof mk>, rq: KeyholeRequest) => assert.rejects(kh.verify(rq), (e: unknown) => e instanceof KeyholeError && e.code === "key_invalid");
    await bad(mk(r.origin), req(r.header.replace(r.s, r.tampered.s)));
    await bad(mk(r.origin), { ...req(r.header.replace(/n=\S+/, "n=" + b64u(randomBytes(16)))), path: r.path });
    await bad(mk(r.origin), { ...req(r.header), path: r.path + "x" });
    await bad(mk("https://evil.example"), req(r.header));
    // our own fresh signature of `text` verifies the same way as the given one (the vector text is what the module signs over)
    const own = sig(dev(r.k), r.text);
    const st2 = new MemoryKeyholeStore(() => r.t);
    st2.write({ set: [[r.k, { entry: "E", role: "child" }]], delete: [] });
    assert.equal((await createKeyholes({ appId: APP, origin: r.origin, store: st2, now: () => r.t }).verify(req(r.header.replace(r.s, own)))).entry, "E");
    // the tampered texts are texts the given s does not sign
    for (const text of [r.tampered.otherPath, r.tampered.otherOrigin]) assert.notEqual(text, r.text);
  }
  for (const a of V.adds) {
    assert.equal(addText(a), a.text, a.name);
    // a signed add verifies under its signer; tampered s and a child's signature do not: seen through accept
    const run = async (s: string) => {
      const store = new MemoryKeyholeStore(() => a.issued);
      store.write({ set: [[a.signer, { entry: "E", role: "parent" }]], delete: [] });
      const kh = createKeyholes({ appId: APP, origin: ORIGIN, store, now: () => a.issued });
      const target = [parent, child, stranger].find((d) => d.pub === a.key)!;
      return (await kh.handle(signedReq(target, "POST", "/keys/accept", { add: { key: a.key, role: a.role, issued: a.issued, signer: a.signer, s } }, a.issued))).status;
    };
    assert.equal(await run(a.s), 200, a.name);
    assert.equal(await run(a.tampered.s), 403, a.name + ": tampered s");
    assert.equal(await run(a.tampered.byChild), 403, a.name + ": signed by a child");
  }
});

test("vectors (1.48): every refused case is key_invalid (a request) or add_invalid (an add)", async () => {
  const r0 = V.requests[0], a0 = V.adds[0];
  assert.equal(V.refused.length, 6);
  for (const c of V.refused) {
    if (c.kind === "req") {
      const st = new MemoryKeyholeStore(() => r0.t);
      st.write({ set: [[c.key, { entry: "E", role: "child" }]], delete: [] });
      const kh = createKeyholes({ appId: APP, origin: r0.origin, store: st, now: () => r0.t });
      const body = new Uint8Array(Buffer.from(r0.body, "utf8"));
      assert.equal(reqText(c.key, r0.method, r0.path, body, r0.origin, r0.t, r0.n), c.text, c.name);
      const rq: KeyholeRequest = { method: r0.method, path: r0.path, headers: { "Login-Billing-Key": `v1 k=${c.key} t=${r0.t} n=${r0.n} s=${c.s}` }, body };
      await assert.rejects(kh.verify(rq), (e: unknown) => e instanceof KeyholeError && e.code === "key_invalid", c.name);
    } else {
      const st = new MemoryKeyholeStore(() => a0.issued);
      st.write({ set: [[a0.signer, { entry: "E", role: "parent" }], [c.key, { entry: "E", role: "parent" }]], delete: [] });
      const kh = createKeyholes({ appId: APP, origin: ORIGIN, store: st, now: () => a0.issued });
      assert.equal(addText({ ...a0, signer: c.key }), c.text, c.name);
      const r = await kh.handle(signedReq(child, "POST", "/keys/accept", { add: { key: a0.key, role: a0.role, issued: a0.issued, signer: c.key, s: c.s } }, a0.issued));
      assert.deepEqual({ status: r.status, body: await r.json() }, { status: 403, body: { error: "add_invalid" } }, c.name);
    }
  }
  // a nonce with a spare bit set is key_invalid too
  const st = new MemoryKeyholeStore(() => r0.t);
  st.write({ set: [[r0.k, { entry: "E", role: "child" }]], delete: [] });
  const n = r0.n.slice(0, -1) + "x"; // "w" is the canonical last character of this nonce's bytes; "x" sets a spare bit
  const body = new Uint8Array(Buffer.from(r0.body, "utf8"));
  assert.equal(Buffer.from(n, "base64url").equals(Buffer.from(r0.n, "base64url")), true);
  const rq: KeyholeRequest = { method: r0.method, path: r0.path, headers: { "Login-Billing-Key": `v1 k=${r0.k} t=${r0.t} n=${n} s=${sig(child, reqText(r0.k, r0.method, r0.path, body, r0.origin, r0.t, n))}` }, body };
  await assert.rejects(createKeyholes({ appId: APP, origin: r0.origin, store: st, now: () => r0.t }).verify(rq), (e: unknown) => e instanceof KeyholeError && e.code === "key_invalid");
});

// ---- the signed request

test("a signed request is accepted; replayed, it is key_replayed", async () => {
  const { store, kh, clock } = setup();
  store.write({ set: [[child.pub, { entry: "E", role: "child" }]], delete: [] });
  const req = signedReq(child, "POST", "/api/items?x=1", { a: 1 }, clock.t);
  assert.deepEqual(await kh.verify(req), { entry: "E", key: child.pub, role: "child" });
  await assert.rejects(kh.verify(req), (e: unknown) => e instanceof KeyholeError && e.code === "key_replayed" && e.status === 401);
  // the same number from another key is another pair; from the same key after t + 120000 it is time_off first
  const fixed = b64u(randomBytes(16));
  store.write({ set: [[parent.pub, { entry: "E", role: "parent" }]], delete: [] });
  await kh.verify(signedReq(child, "GET", "/a", "", clock.t, { n: fixed }));
  await kh.verify(signedReq(parent, "GET", "/a", "", clock.t, { n: fixed }));
});

test("a wrong time is time_off with the server's now; the retry with the corrected time is accepted", async () => {
  const { store, kh, clock } = setup();
  store.write({ set: [[child.pub, { entry: "E", role: "child" }]], delete: [] });
  const wrong = signedReq(child, "POST", "/x", {}, clock.t, { t: clock.t + 120_001 });
  await assert.rejects(kh.verify(wrong), (e: unknown) => e instanceof KeyholeError && e.code === "time_off" && e.now === clock.t && e.status === 401);
  await kh.verify(signedReq(child, "POST", "/x", {}, clock.t, { t: clock.t + 120_000 })); // the edge is inside
  await kh.verify(signedReq(child, "POST", "/x", {}, clock.t, { t: clock.t - 120_000 }));
  const res = await kh.handle(signedReq(child, "POST", "/p/keys/leave", {}, clock.t, { t: clock.t - 500_000 }));
  assert.equal(res.status, 401);
  assert.deepEqual(await res.json(), { error: "time_off", now: clock.t });
  // the client's offset = now - its clock; it signs again with a new nonce
  assert.equal((await kh.handle(signedReq(child, "POST", "/p/keys/leave", {}, clock.t, { t: clock.t }))).status, 200);
});

test("a nonce is kept until t + 120000 and then dropped by the store", async () => {
  const { store, clock } = setup();
  assert.equal(store.useOnce("a", clock.t + 10), true);
  assert.equal(store.useOnce("a", clock.t + 10), false);
  clock.t += 11;
  assert.equal(store.useOnce("a", clock.t + 10), true, "expired record dropped");
});

test("a path or an origin that differs from what was signed is key_invalid; so is a malformed header", async () => {
  const { store, kh, clock } = setup();
  store.write({ set: [[child.pub, { entry: "E", role: "child" }]], delete: [] });
  const code = async (req: KeyholeRequest) => kh.verify(req).then(() => "ok", (e: unknown) => (e as KeyholeError).code);
  assert.equal(await code(signedReq(child, "POST", "/a?x=1", {}, clock.t, { signedPath: "/a?x=2" })), "key_invalid");
  assert.equal(await code(signedReq(child, "POST", "/a", {}, clock.t, { signedOrigin: "https://other.example" })), "key_invalid");
  assert.equal(await code(signedReq(child, "POST", "/a", {}, clock.t, { signedOrigin: "http://api.example.com" })), "key_invalid");
  const ok = signedReq(child, "POST", "/a", {}, clock.t);
  assert.equal(await code({ ...ok, method: "PUT" }), "key_invalid");
  assert.equal(await code({ ...ok, body: bodyBytes({ x: 1 }) }), "key_invalid");
  const h = (ok.headers as Record<string, string>)["Login-Billing-Key"]!;
  for (const bad of ["", "v2" + h.slice(2), h.replace(" t=", "  t="), h + " x=1", h.replace("k=", "k=A"), "Bearer x"]) assert.equal(await code({ ...ok, headers: bad ? { "login-billing-key": bad } : {} }), "key_invalid", bad);
  assert.equal(await code({ ...ok, headers: new Headers() }), "key_invalid");
});

test("the origin is the configured one in any spelling; the request's own url is never read", async () => {
  const clock = { t: T0 };
  const store = new MemoryKeyholeStore(() => clock.t);
  store.write({ set: [[child.pub, { entry: "E", role: "child" }]], delete: [] });
  const kh = createKeyholes({ appId: APP, origin: "HTTPS://API.Example.com:443", store, now: () => clock.t });
  assert.equal((await kh.verify(signedReq(child, "GET", "/a", "", clock.t))).entry, "E");
  assert.throws(() => createKeyholes({ appId: APP, origin: "https://x/path", store }));
  assert.throws(() => createKeyholes({ appId: "a\nb", origin: ORIGIN, store }));
  assert.throws(() => createKeyholes({ appId: "x".repeat(129), origin: ORIGIN, store }));
});

test("a key in no entry is not_signed_in on a product route (verify) and on others and leave", async () => {
  const { kh, call, clock } = setup();
  await assert.rejects(kh.verify(signedReq(child, "GET", "/api/ws", "", clock.t)), (e: unknown) => e instanceof KeyholeError && e.code === "not_signed_in" && e.status === 401);
  assert.deepEqual(await call(child, "others"), { status: 401, body: { error: "not_signed_in" } });
  assert.deepEqual(await call(child, "leave"), { status: 401, body: { error: "not_signed_in" } });
});

// ---- the routes

test("start: a parent makes an entry (event added); twice is already_in_entry; as a child is not_parent", async () => {
  const { call, events, store } = setup();
  const r = await call(parent, "start", { role: "parent" });
  assert.equal(r.status, 200);
  assert.deepEqual(r.body, { entry: b64u(new Uint8Array(16).fill(1)), role: "parent" });
  assert.deepEqual(store.keyhole(parent.pub), { entry: r.body.entry, role: "parent" });
  assert.deepEqual(events, [{ type: "added", entry: r.body.entry as string, key: parent.pub, role: "parent" }]);
  assert.deepEqual(await call(parent, "start", { role: "parent" }), { status: 409, body: { error: "already_in_entry" } });
  assert.deepEqual(await call(child, "start", { role: "child" }), { status: 403, body: { error: "not_parent" } });
  assert.equal(store.keyhole(child.pub), undefined);
  assert.equal(events.length, 1);
  for (const b of [{}, { role: "x" }, "nope", "[1]", "{"]) assert.deepEqual(await call(stranger, "start", b), { status: 400, body: { error: "bad_request" } });
});

async function twoEntries() {
  const w = setup();
  await w.call(parent, "start", { role: "parent" });
  w.events.length = 0;
  return w;
}

test("accept: an add taken puts the key in the signer's entry (added); the same add twice is add_used", async () => {
  const { call, events, store, clock } = await twoEntries();
  const entry = store.keyhole(parent.pub)!.entry;
  const add = makeAdd(parent, child.pub, "child", clock.t - 5_000);
  assert.deepEqual(await call(child, "accept", { add }), { status: 200, body: { entry, role: "child" } });
  assert.deepEqual(store.keyhole(child.pub), { entry, role: "child" });
  assert.deepEqual(events, [{ type: "added", entry, key: child.pub, role: "child" }]);
  assert.deepEqual(await call(child, "accept", { add }), { status: 409, body: { error: "add_used" } });
  assert.equal(events.length, 1);
  // the record is kept until issued + 600000 and then dropped: the add is then time_off by the clock, not add_used
  clock.t += 600_000 + 5_001;
  assert.deepEqual(await call(child, "accept", { add }), { status: 401, body: { error: "time_off", now: clock.t } });
});

test("accept (1.48 K3, Airi's plan): a removed child cannot come back with the high-s twin or a new signature of the same add", async () => {
  const { call, events, store, clock } = await twoEntries();
  const entry = store.keyhole(parent.pub)!.entry;
  const add = makeAdd(parent, child.pub, "child", clock.t - 5_000);
  assert.equal((await call(child, "accept", { add })).status, 200);
  assert.deepEqual(await call(parent, "others"), { status: 200, body: { removed: 1 } });
  assert.equal(store.keyhole(child.pub), undefined);
  events.length = 0;
  // the twin (r, n - s) of the very signature the parent gave
  assert.deepEqual(await call(child, "accept", { add: { ...add, s: twin(add.s) } }), { status: 403, body: { error: "add_invalid" } });
  // another valid (low-s) signature of the same text: the record is the text's, so it is used
  let again = sig(parent, addText(add));
  while (again === add.s) again = sig(parent, addText(add));
  assert.deepEqual(await call(child, "accept", { add: { ...add, s: again } }), { status: 409, body: { error: "add_used" } });
  // the byte-identical add as the control
  assert.deepEqual(await call(child, "accept", { add }), { status: 409, body: { error: "add_used" } });
  assert.equal(store.keyhole(child.pub), undefined);
  assert.deepEqual(events, []);
  assert.equal(store.keyhole(parent.pub)!.entry, entry);
});

test("accept: an add whose request is signed by another key is add_not_yours; nothing is spent", async () => {
  const { call, store, clock } = await twoEntries();
  const add = makeAdd(parent, child.pub, "child", clock.t);
  assert.deepEqual(await call(stranger, "accept", { add }), { status: 403, body: { error: "add_not_yours" } });
  assert.equal(store.keyhole(child.pub), undefined);
  assert.equal((await call(child, "accept", { add })).status, 200, "the owner of the key can still take it");
});

test("accept: an add signed by a child, by a removed key, or by a stranger is refused", async () => {
  const { call, store, clock } = await twoEntries();
  const entry = store.keyhole(parent.pub)!.entry;
  assert.equal((await call(child, "accept", { add: makeAdd(parent, child.pub, "child", clock.t) })).status, 200);
  // signed by a child (it is in the entry, but not a parent)
  const byChild = makeAdd(child, stranger.pub, "child", clock.t);
  assert.deepEqual(await call(stranger, "accept", { add: byChild }), { status: 403, body: { error: "signer_not_parent" } });
  // signed by a removed key: a second parent joins, then is removed by leave
  const p2 = fresh();
  assert.equal((await call(p2, "accept", { add: makeAdd(parent, p2.pub, "parent", clock.t) })).status, 200);
  assert.equal((await call(p2, "leave")).status, 200);
  assert.deepEqual(await call(stranger, "accept", { add: makeAdd(p2, stranger.pub, "child", clock.t) }), { status: 403, body: { error: "signer_not_parent" } });
  // signed by a key that was never in any entry
  assert.deepEqual(await call(stranger, "accept", { add: makeAdd(fresh(), stranger.pub, "child", clock.t) }), { status: 403, body: { error: "signer_not_parent" } });
  // a signature that is not the signer's
  const forged = { ...makeAdd(parent, stranger.pub, "child", clock.t), role: "parent" };
  assert.deepEqual(await call(stranger, "accept", { add: forged }), { status: 403, body: { error: "add_invalid" } });
  assert.deepEqual(await call(stranger, "accept", { add: { ...makeAdd(parent, stranger.pub, "child", clock.t), s: "x" } }), { status: 403, body: { error: "add_invalid" } });
  assert.equal(store.keyhole(stranger.pub), undefined);
  assert.equal(store.keyhole(parent.pub)!.entry, entry);
});

test("accept: an add older (or newer) than 10 minutes is time_off with now; at the edge it is taken", async () => {
  const { call, store, clock } = await twoEntries();
  assert.deepEqual(await call(child, "accept", { add: makeAdd(parent, child.pub, "child", clock.t - 600_001) }), { status: 401, body: { error: "time_off", now: clock.t } });
  assert.deepEqual(await call(child, "accept", { add: makeAdd(parent, child.pub, "child", clock.t + 600_001) }), { status: 401, body: { error: "time_off", now: clock.t } });
  assert.equal(store.keyhole(child.pub), undefined);
  assert.equal((await call(child, "accept", { add: makeAdd(parent, child.pub, "child", clock.t - 600_000) })).status, 200);
});

test("accept (1.49): a child added again changes nothing; a parent cannot add itself (add_invalid); no event", async () => {
  const { call, store, events, clock } = await twoEntries();
  const entry = store.keyhole(parent.pub)!.entry;
  await call(child, "accept", { add: makeAdd(parent, child.pub, "child", clock.t) });
  events.length = 0;
  assert.deepEqual(await call(child, "accept", { add: makeAdd(parent, child.pub, "child", clock.t + 1) }), { status: 200, body: { entry, role: "child" } });
  for (const role of ["parent", "child"] as const) {
    assert.deepEqual(await call(parent, "accept", { add: makeAdd(parent, parent.pub, role, clock.t + 2) }), { status: 403, body: { error: "add_invalid" } }, role);
  }
  assert.deepEqual(events, []);
  assert.deepEqual(store.keys(entry).map((h) => `${h.key}:${h.role}`).sort(), [`${parent.pub}:parent`, `${child.pub}:child`].sort());
});

const parentsOf = (store: MemoryKeyholeStore, entry: string) => store.keys(entry).filter((h) => h.role === "parent").map((h) => h.key);

test("accept (1.49): an add with role parent hands the role over; the old parent is a child and can no longer add or sign out others", async () => {
  const { call, store, events, clock } = await twoEntries();
  const E = store.keyhole(parent.pub)!.entry;
  await call(child, "accept", { add: makeAdd(parent, child.pub, "child", clock.t) });
  events.length = 0;
  // a child of the entry takes the parent role: no event, two roles change
  assert.deepEqual(await call(child, "accept", { add: makeAdd(parent, child.pub, "parent", clock.t + 1) }), { status: 200, body: { entry: E, role: "parent" } });
  assert.deepEqual(events, []);
  assert.deepEqual(parentsOf(store, E), [child.pub]);
  assert.deepEqual(store.keyhole(parent.pub), { entry: E, role: "child" });
  // the old parent is a child now: a second parent is never made by it
  assert.deepEqual(await call(stranger, "accept", { add: makeAdd(parent, stranger.pub, "parent", clock.t + 2) }), { status: 403, body: { error: "signer_not_parent" } });
  assert.deepEqual(await call(parent, "others"), { status: 403, body: { error: "not_parent" } });
  // a new device (in no entry) taking the role over: added as the parent, the signer a child
  assert.deepEqual(await call(stranger, "accept", { add: makeAdd(child, stranger.pub, "parent", clock.t + 3) }), { status: 200, body: { entry: E, role: "parent" } });
  assert.deepEqual(events, [{ type: "added", entry: E, key: stranger.pub, role: "parent" }]);
  assert.deepEqual(parentsOf(store, E), [stranger.pub]);
  assert.deepEqual(store.keyhole(child.pub), { entry: E, role: "child" });
});

test("accept: a child moves alone (removed, added); emptied when it was the last", async () => {
  const { call, store, events, clock } = await twoEntries();
  const E1 = store.keyhole(parent.pub)!.entry;
  const p2 = fresh();
  await call(p2, "start", { role: "parent" });
  const E2 = store.keyhole(p2.pub)!.entry;
  // child in E1 with a sibling, moves to E2: E1 keeps its parent and the sibling
  const sib = fresh();
  await call(child, "accept", { add: makeAdd(parent, child.pub, "child", clock.t) });
  await call(sib, "accept", { add: makeAdd(parent, sib.pub, "child", clock.t) });
  events.length = 0;
  assert.deepEqual(await call(child, "accept", { add: makeAdd(p2, child.pub, "child", clock.t) }), { status: 200, body: { entry: E2, role: "child" } });
  assert.deepEqual(events, [{ type: "removed", entry: E1, key: child.pub, role: "child" }, { type: "added", entry: E2, key: child.pub, role: "child" }]);
  assert.deepEqual(store.keyhole(child.pub), { entry: E2, role: "child" });
  assert.deepEqual(store.keys(E1).map((h) => h.key).sort(), [parent.pub, sib.pub].sort());
  // a child alone in its entry moves: the old entry is emptied
  const lone = fresh();
  store.write({ set: [[lone.pub, { entry: "LONE", role: "child" }]], delete: [] });
  events.length = 0;
  await call(lone, "accept", { add: makeAdd(parent, lone.pub, "child", clock.t) });
  assert.deepEqual(events, [{ type: "removed", entry: "LONE", key: lone.pub, role: "child" }, { type: "added", entry: E1, key: lone.pub, role: "child" }, { type: "emptied", entry: "LONE" }]);
});

test("accept (1.49): a parent of another entry added as a child brings its devices along as children in one write (joined); the old entry is gone", async () => {
  const { call, store, events, clock } = await twoEntries();
  const E1 = store.keyhole(parent.pub)!.entry;
  const p2 = fresh(), c2 = fresh(), c3 = fresh();
  await call(p2, "start", { role: "parent" });
  const E2 = store.keyhole(p2.pub)!.entry;
  await call(c2, "accept", { add: makeAdd(p2, c2.pub, "child", clock.t) });
  await call(c3, "accept", { add: makeAdd(p2, c3.pub, "child", clock.t) });
  events.length = 0;
  let writes = 0;
  const orig = store.write.bind(store);
  store.write = (ops) => { writes++; orig(ops); };
  assert.deepEqual(await call(p2, "accept", { add: makeAdd(parent, p2.pub, "child", clock.t) }), { status: 200, body: { entry: E1, role: "child" } });
  assert.equal(writes, 1);
  assert.deepEqual(events, [{ type: "joined", from: E2, into: E1 }]);
  assert.deepEqual(store.keys(E2), []);
  assert.deepEqual(store.keys(E1).map((h) => `${h.key}:${h.role}`).sort(), [`${parent.pub}:parent`, `${p2.pub}:child`, `${c2.pub}:child`, `${c3.pub}:child`].sort());
  // p2 is a child now: its adds are refused
  assert.deepEqual(await call(stranger, "accept", { add: makeAdd(p2, stranger.pub, "child", clock.t + 1) }), { status: 403, body: { error: "signer_not_parent" } });
});

test("accept (1.49): a parent of another entry taking the role over brings its devices as children and is the one parent", async () => {
  const { call, store, events, clock } = await twoEntries();
  const E1 = store.keyhole(parent.pub)!.entry;
  const p2 = fresh(), c2 = fresh();
  await call(p2, "start", { role: "parent" });
  const E2 = store.keyhole(p2.pub)!.entry;
  await call(c2, "accept", { add: makeAdd(p2, c2.pub, "child", clock.t) });
  events.length = 0;
  assert.deepEqual(await call(p2, "accept", { add: makeAdd(parent, p2.pub, "parent", clock.t) }), { status: 200, body: { entry: E1, role: "parent" } });
  assert.deepEqual(events, [{ type: "joined", from: E2, into: E1 }]);
  assert.deepEqual(parentsOf(store, E1), [p2.pub]);
  assert.deepEqual(store.keys(E1).map((h) => `${h.key}:${h.role}`).sort(), [`${parent.pub}:child`, `${p2.pub}:parent`, `${c2.pub}:child`].sort());
});

test("accept (1.49): an entry kept from 0.21.x with two parents: a hand-over to the other parent leaves one", async () => {
  const { call, store, clock } = await twoEntries();
  const E = store.keyhole(parent.pub)!.entry;
  store.write({ set: [[child.pub, { entry: E, role: "parent" }]], delete: [] });
  assert.equal((await call(child, "accept", { add: makeAdd(parent, child.pub, "parent", clock.t) })).status, 200);
  assert.deepEqual(parentsOf(store, E), [child.pub]);
});

// ---- admit and me (1.57)

test("admit: a parent takes a browser key as a child (added); keys/me then answers its entry and role; the same add twice is add_used", async () => {
  const { call, store, events, clock } = await twoEntries();
  const E = store.keyhole(parent.pub)!.entry;
  const add = makeAdd(parent, child.pub, "child", clock.t - 5_000);
  assert.deepEqual(await call(child, "me"), { status: 401, body: { error: "not_signed_in" } });
  assert.deepEqual(await call(parent, "admit", { add }), { status: 200, body: { entry: E, role: "child" } });
  assert.deepEqual(store.keyhole(child.pub), { entry: E, role: "child" });
  assert.deepEqual(events, [{ type: "added", entry: E, key: child.pub, role: "child" }]);
  assert.deepEqual(await call(child, "me"), { status: 200, body: { entry: E, role: "child" } });
  assert.deepEqual(await call(parent, "me"), { status: 200, body: { entry: E, role: "parent" } });
  assert.deepEqual(await call(parent, "admit", { add }), { status: 409, body: { error: "add_used" } });
  assert.equal(events.length, 1);
});

test("admit: role parent, the caller's own key, and a key that is no P-256 point are refused; nothing is stored or spent", async () => {
  const { call, store, events, clock } = await twoEntries();
  assert.deepEqual(await call(parent, "admit", { add: makeAdd(parent, child.pub, "parent", clock.t) }), { status: 403, body: { error: "add_invalid" } });
  assert.deepEqual(await call(parent, "admit", { add: makeAdd(parent, parent.pub, "child", clock.t) }), { status: 403, body: { error: "add_invalid" } });
  assert.deepEqual(await call(parent, "admit", { add: makeAdd(parent, "A".repeat(87), "child", clock.t) }), { status: 400, body: { error: "bad_request" } });
  assert.deepEqual(await call(parent, "admit", { add: makeAdd(parent, "BA" + "A".repeat(85), "child", clock.t) }), { status: 400, body: { error: "bad_request" } });
  assert.deepEqual(await call(parent, "admit", {}), { status: 400, body: { error: "bad_request" } });
  assert.deepEqual(await call(parent, "admit", { add: { key: child.pub, role: "child", issued: "now", signer: parent.pub, s: "x" } }), { status: 400, body: { error: "bad_request" } });
  assert.equal(store.keyhole(child.pub), undefined);
  assert.deepEqual(events, []);
  // the refusals spent nothing: the good add is still taken
  assert.equal((await call(parent, "admit", { add: makeAdd(parent, child.pub, "child", clock.t) })).status, 200);
});

test("admit: an add signed by another key than the caller is add_not_yours; a caller that is not a parent is signer_not_parent", async () => {
  const { call, store, clock } = await twoEntries();
  await call(child, "accept", { add: makeAdd(parent, child.pub, "child", clock.t) });
  assert.deepEqual(await call(child, "admit", { add: makeAdd(parent, stranger.pub, "child", clock.t) }), { status: 403, body: { error: "add_not_yours" } });
  assert.deepEqual(await call(child, "admit", { add: makeAdd(child, stranger.pub, "child", clock.t) }), { status: 403, body: { error: "signer_not_parent" } });
  assert.deepEqual(await call(stranger, "admit", { add: makeAdd(stranger, fresh().pub, "child", clock.t) }), { status: 403, body: { error: "signer_not_parent" } });
  assert.equal(store.keyhole(stranger.pub), undefined);
});

test("admit: a wrong signature is add_invalid (also the high-s twin); an add outside 10 minutes is time_off with now", async () => {
  const { call, store, clock } = await twoEntries();
  const add = makeAdd(parent, child.pub, "child", clock.t);
  assert.deepEqual(await call(parent, "admit", { add: { ...add, s: makeAdd(stranger, child.pub, "child", clock.t).s } }), { status: 403, body: { error: "add_invalid" } });
  assert.deepEqual(await call(parent, "admit", { add: { ...add, s: twin(add.s) } }), { status: 403, body: { error: "add_invalid" } });
  assert.deepEqual(await call(parent, "admit", { add: { ...add, issued: add.issued + 1 } }), { status: 403, body: { error: "add_invalid" } });
  assert.deepEqual(await call(parent, "admit", { add: makeAdd(parent, child.pub, "child", clock.t - 600_001) }), { status: 401, body: { error: "time_off", now: clock.t } });
  assert.deepEqual(await call(parent, "admit", { add: makeAdd(parent, child.pub, "child", clock.t + 600_001) }), { status: 401, body: { error: "time_off", now: clock.t } });
  assert.equal(store.keyhole(child.pub), undefined);
  assert.equal((await call(parent, "admit", { add: makeAdd(parent, child.pub, "child", clock.t - 600_000) })).status, 200);
});

test("admit: a browser key already a child of the same entry is a no-op; a child of another entry moves; a parent of another entry joins with its devices", async () => {
  const { call, store, events, clock } = await twoEntries();
  const E = store.keyhole(parent.pub)!.entry;
  await call(parent, "admit", { add: makeAdd(parent, child.pub, "child", clock.t) });
  events.length = 0;
  assert.deepEqual(await call(parent, "admit", { add: makeAdd(parent, child.pub, "child", clock.t + 1) }), { status: 200, body: { entry: E, role: "child" } });
  assert.deepEqual(events, []);
  // a child of another entry moves (removed, added; emptied as it was the last)
  const other = fresh(), otherParent = fresh();
  await call(otherParent, "start", { role: "parent" });
  await call(other, "accept", { add: makeAdd(otherParent, other.pub, "child", clock.t) });
  const E2 = store.keyhole(otherParent.pub)!.entry;
  events.length = 0;
  assert.deepEqual(await call(otherParent, "admit", { add: makeAdd(otherParent, child.pub, "child", clock.t + 2) }), { status: 200, body: { entry: E2, role: "child" } });
  assert.deepEqual(store.keyhole(child.pub), { entry: E2, role: "child" });
  assert.deepEqual(events, [{ type: "removed", entry: E, key: child.pub, role: "child" }, { type: "added", entry: E2, key: child.pub, role: "child" }]);
  // a parent of another entry (with its device) admitted by this entry's parent: both become children of the signer's entry
  events.length = 0;
  assert.deepEqual(await call(parent, "admit", { add: makeAdd(parent, otherParent.pub, "child", clock.t + 3) }), { status: 200, body: { entry: E, role: "child" } });
  assert.deepEqual(store.keyhole(otherParent.pub), { entry: E, role: "child" });
  assert.deepEqual(store.keyhole(other.pub), { entry: E, role: "child" });
  assert.deepEqual(events, [{ type: "joined", from: E2, into: E }]);
});

test("me: a request nonce is used once (key_replayed); a bad signature is key_invalid", async () => {
  const { kh, clock } = setup();
  await kh.handle(signedReq(parent, "POST", "/keys/start", { role: "parent" }, clock.t));
  const rq = signedReq(parent, "POST", "/keys/me", {}, clock.t);
  assert.equal((await kh.handle(rq)).status, 200);
  const again = await kh.handle(rq);
  assert.deepEqual([again.status, await again.json()], [401, { error: "key_replayed" }]);
  const bad = signedReq(parent, "POST", "/keys/me", {}, clock.t, { signedPath: "/keys/other" });
  assert.equal((await kh.handle(bad)).status, 401);
});

test("admit: the same request nonce twice is key_replayed", async () => {
  const { kh, clock } = setup();
  await kh.handle(signedReq(parent, "POST", "/keys/start", { role: "parent" }, clock.t));
  const rq = signedReq(parent, "POST", "/keys/admit", { add: makeAdd(parent, child.pub, "child", clock.t), consent: consentFor(child, rid(), clock.t + 600_000) }, clock.t);
  assert.equal((await kh.handle(rq)).status, 200);
  const again = await kh.handle(rq);
  assert.deepEqual([again.status, await again.json()], [401, { error: "key_replayed" }]);
});

test("others: a parent removes every other keyhole (removed for each); a child is not_parent", async () => {
  const { call, store, events, clock } = await twoEntries();
  const entry = store.keyhole(parent.pub)!.entry;
  const p2 = fresh();
  await call(child, "accept", { add: makeAdd(parent, child.pub, "child", clock.t) });
  await call(p2, "accept", { add: makeAdd(parent, p2.pub, "child", clock.t) });
  events.length = 0;
  assert.deepEqual(await call(child, "others"), { status: 403, body: { error: "not_parent" } });
  assert.equal(store.keys(entry).length, 3);
  assert.deepEqual(await call(parent, "others"), { status: 200, body: { removed: 2 } });
  assert.deepEqual(store.keys(entry), [{ key: parent.pub, role: "parent" }]);
  assert.deepEqual(events.map((e) => e.type), ["removed", "removed"]);
  assert.deepEqual(events.map((e) => (e as { key: string }).key).sort(), [child.pub, p2.pub].sort());
  assert.deepEqual(await call(child, "leave"), { status: 401, body: { error: "not_signed_in" } });
  events.length = 0;
  assert.deepEqual(await call(parent, "others"), { status: 200, body: { removed: 0 } });
  assert.deepEqual(events, []);
});

test("leave: removes the caller's keyhole (removed); emptied when it was the last", async () => {
  const { call, store, events, clock } = await twoEntries();
  const entry = store.keyhole(parent.pub)!.entry;
  await call(child, "accept", { add: makeAdd(parent, child.pub, "child", clock.t) });
  events.length = 0;
  assert.deepEqual(await call(child, "leave"), { status: 200, body: {} });
  assert.equal(store.keyhole(child.pub), undefined);
  assert.deepEqual(events, [{ type: "removed", entry, key: child.pub, role: "child" }]);
  events.length = 0;
  assert.deepEqual(await call(parent, "leave"), { status: 200, body: {} });
  assert.deepEqual(events, [{ type: "removed", entry, key: parent.pub, role: "parent" }, { type: "emptied", entry }]);
});

test("a throwing or rejecting onEvent never fails the call; events still come in order", async () => {
  for (const mode of ["throw", "reject"]) {
    const clock = { t: T0 };
    const store = new MemoryKeyholeStore(() => clock.t);
    const seen: string[] = [];
    const kh = createKeyholes({ appId: APP, origin: ORIGIN, store, now: () => clock.t, onEvent: (e) => { seen.push(e.type); if (mode === "throw") throw new Error("boom"); return Promise.reject(new Error("boom")); } });
    const call = async (d: Dev, route: string, body: unknown) => (await kh.handle(signedReq(d, "POST", "/keys/" + route, body, clock.t))).status;
    assert.equal(await call(parent, "start", { role: "parent" }), 200);
    assert.equal(await call(child, "accept", { add: makeAdd(parent, child.pub, "child", clock.t) }), 200);
    assert.equal(await call(parent, "others", {}), 200);
    assert.equal(await call(parent, "leave", {}), 200);
    assert.deepEqual(seen, ["added", "added", "removed", "removed", "emptied"]);
  }
});

test("a store that fails is internal; the answer echoes nothing; nothing is logged", async () => {
  const clock = { t: T0 };
  const inner = new MemoryKeyholeStore(() => clock.t);
  const store: KeyholeStore = { keyhole: (k) => inner.keyhole(k), keys: (e) => inner.keys(e), useOnce: (i, u) => inner.useOnce(i, u), write: () => { throw new Error("secret-detail " + parent.pub); } };
  const kh = createKeyholes({ appId: APP, origin: ORIGIN, store, now: () => clock.t });
  const saved = { ...console };
  const seen: string[] = [];
  for (const m of ["log", "info", "warn", "error", "debug", "trace"] as const) console[m] = (...a: unknown[]) => { seen.push(a.map(String).join(" ")); };
  try {
    const r = await kh.handle(signedReq(parent, "POST", "/keys/start", { role: "parent" }, clock.t));
    assert.equal(r.status, 500);
    const text = await r.text();
    assert.equal(text, '{"error":"internal"}');
    for (const bad of [signedReq(parent, "POST", "/keys/start", "{", clock.t), signedReq(parent, "POST", "/keys/nope", {}, clock.t), signedReq(parent, "GET", "/keys/start", {}, clock.t)]) {
      const e = await kh.handle(bad);
      assert.ok(!(await e.text()).includes(parent.pub));
    }
  } finally {
    Object.assign(console, saved);
  }
  assert.deepEqual(seen, []);
});

test("routes: only POST on the six routes; anything else is not_found without a signature check", async () => {
  const { kh, clock } = setup();
  const r = await kh.handle(signedReq(parent, "GET", "/p/keys/start", {}, clock.t));
  assert.deepEqual([r.status, await r.json()], [404, { error: "not_found" }]);
  const r2 = await kh.handle({ method: "POST", path: "/p/keys/other", headers: {}, body: new Uint8Array() });
  assert.equal(r2.status, 404);
  const r3 = await kh.handle({ method: "POST", path: "/p/keys/start", headers: {}, body: new Uint8Array() });
  assert.deepEqual([r3.status, await r3.json()], [401, { error: "key_invalid" }]);
});


// ---- the browser's consent (1.59, Airi's B1 on 0.24.0)

const refused = { status: 403, body: { error: "consent_invalid" } };

test("admit 1.59: a stranger who saw a browser's QR cannot admit, move or pre-empt its key (fails on 0.24.0, where any parent's add was taken)", async () => {
  const { call, store, events, clock } = await twoEntries();
  const E = store.keyhole(parent.pub)!.entry;
  await call(stranger, "start", { role: "parent" });
  const E2 = store.keyhole(stranger.pub)!.entry;
  events.length = 0;
  // pre-empt: the key is in no entry yet
  assert.deepEqual(await call(stranger, "admit", { add: makeAdd(stranger, child.pub, "child", clock.t), consent: null }), refused);
  assert.deepEqual(await call(stranger, "admit", { add: makeAdd(stranger, child.pub, "child", clock.t) , consent: consentFor(stranger, rid(), clock.t + 600_000) }), refused, "a consent signed by another key");
  assert.equal(store.keyhole(child.pub), undefined);
  // the browser is admitted into the parent's entry, with its own consent
  assert.equal((await call(parent, "admit", { add: makeAdd(parent, child.pub, "child", clock.t) })).status, 200);
  events.length = 0;
  // move: a key already admitted stays where its browser put it
  assert.deepEqual(await call(stranger, "admit", { add: makeAdd(stranger, child.pub, "child", clock.t + 1), consent: null }), refused);
  assert.deepEqual(store.keyhole(child.pub), { entry: E, role: "child" });
  // absorb: a parent's key with its devices
  const other = fresh();
  await call(other, "start", { role: "parent" });
  events.length = 0;
  assert.deepEqual(await call(stranger, "admit", { add: makeAdd(stranger, other.pub, "child", clock.t + 2), consent: consentFor(stranger, rid(), clock.t + 600_000) }), refused);
  assert.notEqual(store.keyhole(other.pub)!.entry, E2);
  assert.deepEqual(events, []);
});

test("admit 1.59: no consent, a replayed, an expired, another key's, another app's and a tampered consent change nothing; a valid one is taken once", async () => {
  const { call, store, events, clock } = await twoEntries();
  const E = store.keyhole(parent.pub)!.entry;
  const add = (n = 0) => makeAdd(parent, child.pub, "child", clock.t + n);
  const id = rid(), exp = clock.t + 600_000;
  const good = consentFor(child, id, exp);
  for (const [name, consent] of [
    ["missing", null],
    ["not an object", "yes"],
    ["another key's", consentFor(stranger, id, exp)],
    ["another app's", consentFor(child, id, exp, "other.app")],
    ["another exp", { ...good, exp: exp + 1 }],
    ["another id", { ...good, id: rid() }],
    ["expired", consentFor(child, id, clock.t - 1)],
    ["too far ahead", consentFor(child, id, clock.t + 1_200_001)],
    ["id not 16 bytes", consentFor(child, "AAAA", exp)],
    ["exp not a number", { ...good, exp: String(exp) }],
    ["high-s twin", { ...good, s: twin(good.s) }],
  ] as const) assert.deepEqual(await call(parent, "admit", { add: add(), consent }), refused, name);
  assert.equal(store.keyhole(child.pub), undefined);
  assert.deepEqual(events, []);
  // a refusal after the consent was checked (the add is out of time) does not spend it
  assert.deepEqual(await call(parent, "admit", { add: makeAdd(parent, child.pub, "child", clock.t - 600_001), consent: good }), { status: 401, body: { error: "time_off", now: clock.t } });
  assert.deepEqual(await call(parent, "admit", { add: add(1), consent: good }), { status: 200, body: { entry: E, role: "child" } });
  // spent: the same consent with a new add is refused, also for another entry's parent, and nothing moves
  await call(stranger, "start", { role: "parent" });
  assert.deepEqual(await call(parent, "admit", { add: add(2), consent: good }), refused);
  assert.deepEqual(await call(stranger, "admit", { add: makeAdd(stranger, child.pub, "child", clock.t + 3), consent: good }), refused);
  assert.deepEqual(store.keyhole(child.pub), { entry: E, role: "child" });
  // the last instant of exp still counts; one more ms does not
  clock.t = exp;
  assert.deepEqual(await call(parent, "admit", { add: makeAdd(parent, child.pub, "child", clock.t), consent: consentFor(child, rid(), exp) }), { status: 200, body: { entry: E, role: "child" } });
  clock.t = exp + 1;
  assert.deepEqual(await call(parent, "admit", { add: makeAdd(parent, child.pub, "child", clock.t), consent: consentFor(child, rid(), exp) }), refused);
});

test("admit 1.59: a spent consent stays spent until its exp is past, so it cannot come back with the same id", async () => {
  const { call, store, clock } = await twoEntries();
  const id = rid(), exp = clock.t + 600_000;
  const c = consentFor(child, id, exp);
  assert.equal((await call(parent, "admit", { add: makeAdd(parent, child.pub, "child", clock.t), consent: c })).status, 200);
  await call(child, "leave");
  assert.equal(store.keyhole(child.pub), undefined);
  assert.deepEqual(await call(parent, "admit", { add: makeAdd(parent, child.pub, "child", clock.t + 1), consent: c }), refused, "a browser that left needs a new consent");
  assert.equal((await call(parent, "admit", { add: makeAdd(parent, child.pub, "child", clock.t + 2), consent: consentFor(child, rid(), exp) })).status, 200);
});

test("recovery serializes competing children, removes just the expected parent, and rejects replay", async () => {
  const s = setup();
  const { entry } = (await s.call(parent, "start", { role: "parent" })).body;
  for (const d of [child, stranger]) {
    assert.equal((await s.call(d, "accept", { add: makeAdd(parent, d.pub, "child", s.clock.t) })).status, 200);
    assert.deepEqual((await s.call(d, "recovery")).body, { entry, role: "child", parent: parent.pub, parents: [parent.pub] });
    assert.deepEqual((await s.call(d, "me")).body, { entry, role: "child" });
  }
  const uses = [child, stranger].map((d) => signedReq(d, "POST", "/p/keys/recover", { entry, parent: parent.pub }, s.clock.t));
  const rs = await Promise.all(uses.map((req) => s.kh.handle(req)));
  assert.deepEqual(rs.map((r) => r.status).sort(), [200, 409]);
  const won = rs.findIndex((r) => r.ok);
  const winner = [child, stranger][won]!;
  const loser = [child, stranger][1 - won]!;
  assert.deepEqual(await rs[won]!.json(), { entry, role: "parent" });
  assert.deepEqual(await rs[1 - won]!.json(), { error: "recovery_changed" });
  assert.deepEqual((await s.call(winner, "recovery")).body, { entry, role: "parent", parent: winner.pub, parents: [winner.pub] });
  assert.deepEqual((await s.call(loser, "me")).body, { entry, role: "child" });
  assert.deepEqual((await s.call(parent, "me")).body, { error: "not_signed_in" });
  assert.deepEqual(await (await s.kh.handle(uses[won]!)).json(), { error: "key_replayed" });
  assert.deepEqual(s.events.filter((e) => e.type === "removed"), [{ type: "removed", entry, key: parent.pub, role: "parent" }]);
});

test("recovery requires the registered child and exact entry and still works without a parent", async () => {
  const s = setup();
  const { entry } = (await s.call(parent, "start", { role: "parent" })).body;
  await s.call(child, "accept", { add: makeAdd(parent, child.pub, "child", s.clock.t) });
  const previous = { entry, parent: parent.pub };
  assert.deepEqual((await s.call(stranger, "recover", previous)).body, { error: "not_signed_in" });
  assert.deepEqual((await s.call(parent, "recover", previous)).body, { error: "not_child" });
  assert.deepEqual((await s.call(child, "recover", { ...previous, entry: "another" })).body, { error: "recovery_changed" });
  await s.call(parent, "leave");
  assert.deepEqual((await s.call(child, "recover", previous)).body, { error: "recovery_changed" });
  assert.deepEqual((await s.call(child, "recovery")).body, { entry, role: "child", parent: null, parents: [] });
  assert.deepEqual((await s.call(child, "recover", { entry, parent: null })).body, { entry, role: "parent" });
  assert.equal(s.events.filter((e) => e.type === "removed").length, 1);
});

test("a joined v0.21.1 entry can recover both unavailable parents without disturbing children", async () => {
  const legacy = JSON.parse(readFileSync(new URL("../../../vectors/keyholes/legacy-joined.json", import.meta.url), "utf8")) as {
    entry: string; keyholes: { key: string; role: KeyholeRole }[];
  };
  const { entry, keyholes } = legacy;
  const parents = keyholes.filter((hole) => hole.role === "parent").map((hole) => hole.key).sort();
  const sibling = keyholes.find((hole) => hole.role === "child" && hole.key !== child.pub)!;
  const s = setup();
  s.store.write({ set: keyholes.map(({ key, role }) => [key, { entry, role }]), delete: [] });
  assert.deepEqual((await s.call(child, "recovery")).body, { entry, role: "child", parents });
  for (const stale of [{ entry, parent: parents[0] }, { entry, parents: [parents[1]] }, { entry, parents: [] }]) {
    assert.deepEqual((await s.call(child, "recover", stale)).body, { error: "recovery_changed" });
    assert.deepEqual(s.store.keys(entry), keyholes);
  }
  assert.deepEqual((await s.call(child, "recover", { entry, parents: [parents[0], parents[0]] })).body, { error: "bad_request" });
  assert.deepEqual((await s.call(child, "recover", { entry, parents: parents.toReversed() })).body, { entry, role: "parent" });
  assert.deepEqual(s.store.keys(entry), [{ key: child.pub, role: "parent" }, sibling]);
  assert.deepEqual(s.events, parents.map((key) => ({ type: "removed", entry, key, role: "parent" })));
  assert.deepEqual((await s.call(parent, "me")).body, { error: "not_signed_in" });
  assert.deepEqual((await s.call(stranger, "me")).body, { error: "not_signed_in" });
});

test("a legacy snapshot cannot remove a parent added after the snapshot", async () => {
  const s = setup();
  const second = fresh(), newer = fresh();
  const entry = "E";
  s.store.write({ set: [[parent.pub, { entry, role: "parent" }], [second.pub, { entry, role: "parent" }], [child.pub, { entry, role: "child" }]], delete: [] });
  const { parents } = (await s.call(child, "recovery")).body;
  await s.call(second, "leave");
  await s.call(newer, "accept", { add: makeAdd(parent, newer.pub, "parent", s.clock.t) });
  const before = s.store.keys(entry);
  assert.deepEqual((await s.call(child, "recover", { entry, parents })).body, { error: "recovery_changed" });
  assert.deepEqual(s.store.keys(entry), before);
  assert.deepEqual((await s.call(newer, "me")).body, { entry, role: "parent" });
});
