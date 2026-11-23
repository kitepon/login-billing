import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createWebClient, slotIdFromQr, LoginBillingClientError, type PassStore } from "./index.js";
import { approverInput, b64u, crockford, fromB64u, starterInput, tag, typedForm, verify } from "./binding.js";
import { createLoginBilling, createHandler, MemoryStorage } from "../server/index.js";
import { fakeFetch, idToken, json, rsaKeys, SUB } from "../testing/fixtures.js";

// Contract 1.17, "Handoff payloads": the web part starts checked handoffs. A tiny reference approver plays the phone.
const vectors = JSON.parse(readFileSync(new URL("../../../vectors/handoff-tags.json", import.meta.url), "utf8")) as { cases: Record<string, string>[] };
const rsa = await rsaKeys();
const enc = (s: string) => new TextEncoder().encode(s);
const code = (c: string) => (e: unknown) => e instanceof LoginBillingClientError && e.code === c;

test("the shared vectors: secret as 16 Crockford characters, typed form, QR payload, both tags", async () => {
  for (const c of vectors.cases) {
    const secret = Uint8Array.from(Buffer.from(c.secretHex!, "hex"));
    assert.equal(crockford(secret), c.secretCrockford);
    assert.equal(typedForm(c.serverShortCode!, secret), c.typed);
    assert.equal(c.qrPayload, "lbq2:" + c.slotId + "." + c.secretCrockford);
    const ps = fromB64u(c.starterPayload!), pa = fromB64u(c.approverPayload!);
    assert.equal(b64u(await tag(secret, starterInput(ps))), c.starterTag, c.name);
    assert.equal(b64u(await tag(secret, approverInput(c.slotId!, ps, pa))), c.approverTag, c.name);
    assert.ok(await verify(secret, approverInput(c.slotId!, ps, pa), c.approverTag));
    assert.ok(!(await verify(secret, approverInput(c.slotId!, ps, pa), c.starterTag)), "one direction's tag never passes for the other");
  }
});

async function setup() {
  const f = fakeFetch([(u) => u.host === "appleid.apple.com" ? json({ keys: [{ ...rsa.jwk, kid: "kid1" }] }) : undefined]);
  const lb = createLoginBilling({ signIn: { apple: ["b"] }, products: [{ productId: "m", store: "apple", kind: "subscription" }], kKey: new Uint8Array(32).fill(1), passKeys: { current: { id: "k1", key: new Uint8Array(32).fill(2) } }, storage: new MemoryStorage(), billing: "off", fetch: f.fetch });
  const h = createHandler(lb, { prefix: "/auth/v1", origins: ["https://app.example"] });
  const { nonce } = await lb.signInNonce();
  const hashed = Buffer.from(await crypto.subtle.digest("SHA-256", enc(nonce))).toString("hex");
  const phone = await lb.signIn({ provider: "apple", idToken: await idToken(rsa.pair.privateKey, { iss: "https://appleid.apple.com", aud: "b", sub: SUB, exp: Math.floor(Date.now() / 1000) + 600, nonce: hashed }), nonce });
  const sent: string[] = [];
  let edit: ((path: string, body: Record<string, unknown>) => Record<string, unknown>) | undefined;
  const desktop = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init);
    sent.push(req.url + " " + (await req.clone().text()) + " " + (req.headers.get("authorization") ?? ""));
    const res = (await h.handle(req)) ?? new Response("{}", { status: 404 });
    if (!edit || !res.ok) return res;
    const path = new URL(req.url).pathname.replace("/auth/v1/", "");
    return new Response(JSON.stringify(edit(path, await res.json() as Record<string, unknown>)), { status: res.status, headers: res.headers });
  }) as typeof fetch;
  let saved: string | undefined;
  const store: PassStore = { get: async () => saved, set: async (p) => { saved = p; }, delete: async () => { saved = undefined; } };
  return { lb, phone, sent, store, saved: () => saved, desktop, setEdit: (e: typeof edit) => { edit = e; } };
}

/** What the approving part does (the phone parts implement the same; their own tests cover them). */
async function approve(lb: ReturnType<typeof createLoginBilling>, phonePass: string, input: string, payloadA: Uint8Array) {
  const qr = /^lbq2:([A-Za-z0-9_-]{22})\.([0-9A-Z]{16})$/.exec(input);
  const typed = input.toUpperCase().replace(/[\s-]/g, "");
  const secretText = qr ? qr[2]! : typed.slice(8);
  let bits = 0n;
  for (const ch of secretText) bits = (bits << 5n) | BigInt("0123456789ABCDEFGHJKMNPQRSTVWXYZ".indexOf(ch));
  const secret = Uint8Array.from({ length: 10 }, (_, i) => Number((bits >> BigInt((9 - i) * 8)) & 255n));
  const a = await lb.handoffApprove(phonePass, qr ? { slotId: qr[1]! } : { shortCode: typed.slice(0, 8) }) as { slotId: string; payload?: string; tag?: string };
  if (qr && a.slotId !== qr[1]) throw new Error("binding_failed");
  const ps = fromB64u(a.payload ?? "");
  if (!(await verify(secret, starterInput(ps), a.tag))) throw new Error("binding_failed");
  await lb.handoffConfirm(phonePass, { slotId: a.slotId, payload: b64u(payloadA), tag: b64u(await tag(secret, approverInput(a.slotId, ps, payloadA))) } as never);
  return { starterPayload: ps, slotId: a.slotId };
}

test("a checked handoff carries both payloads end to end; the secret never goes to the server", async () => {
  const { lb, phone, sent, store, saved, desktop } = await setup();
  const app = createWebClient({ baseUrl: "https://api.example/auth/v1", carrier: "bearer", store, fetch: desktop, pollMs: 2 });
  const s = await app.startLogin("Linux PC", enc("starter key"));
  assert.match(s.qrPayload, /^lbq2:[A-Za-z0-9_-]{22}\.[0-9A-Z]{16}$/);
  assert.match(s.shortCode, /^[0-9A-Z]{4}-[0-9A-Z]{4} [0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$/);
  const secret = s.qrPayload.slice(-16);
  const waiting = app.waitForPass();
  const got = await approve(lb, phone.pass, s.qrPayload, enc("approver key"));
  assert.deepEqual(got.starterPayload, enc("starter key"));
  const theirs = await waiting;
  assert.deepEqual(theirs, enc("approver key"));
  assert.ok(saved(), "the pass is kept after the check");
  const typed = await app.startLogin("Linux PC", enc("again"));
  const w2 = app.waitForPass();
  assert.deepEqual((await approve(lb, phone.pass, typed.shortCode.toLowerCase(), new Uint8Array())).starterPayload, enc("again"), "the typed form, case-insensitive");
  assert.deepEqual(await w2, new Uint8Array(), "an empty approver payload, still checked");
  const secret2 = typed.shortCode.slice(10).replace(/-/g, "");
  for (const line of sent) for (const sec of [secret, secret2]) assert.ok(!line.includes(sec), "the secret is in no request");
  await assert.rejects(app.waitForPass(), code("slot_gone"), "the handoff state, secret included, is gone");
});

test("a swapped approver payload fails: binding_failed, no pass kept, the taken pass signed out", async () => {
  const { lb, phone, store, saved, desktop, setEdit } = await setup();
  const app = createWebClient({ baseUrl: "https://api.example/auth/v1", carrier: "bearer", store, fetch: desktop, pollMs: 2 });
  let taken: string | undefined;
  setEdit((path, body) => {
    if (path === "handoff/take" && body.status === "ready") { taken = body.pass as string; return { ...body, payload: b64u(enc("server's key")) }; }
    return body;
  });
  const s = await app.startLogin("PC", enc("starter key"));
  const waiting = app.waitForPass();
  await approve(lb, phone.pass, s.qrPayload, enc("approver key"));
  await assert.rejects(waiting, code("binding_failed"));
  assert.equal(saved(), undefined);
  await assert.rejects(lb.check(taken!), (e: unknown) => (e as { code: string }).code === "pass_refused", "signed out");
});

test("a routed code (contract 1.17): the approver gets the genuine starter payload, the starter refuses the answer from the other slot", async () => {
  const { lb, phone, store, saved, desktop, setEdit } = await setup();
  const app = createWebClient({ baseUrl: "https://api.example/auth/v1", carrier: "bearer", store, fetch: desktop, pollMs: 2 });
  // The server copies the genuine starter payload and tag into a slot of its own and routes the typed code there.
  const s = await app.startLogin("PC", enc("starter key"));
  const copied = await lb.handoffApprove(phone.pass, { slotId: slotIdFromQr(s.qrPayload)! }) as { payload: string; tag: string };
  const routed = await lb.handoffStart({ deviceLabel: "PC", payload: copied.payload, tag: copied.tag } as never);
  const typedSecret = s.shortCode.slice(10);
  const otherCode = routed.shortCode.replace("-", "");
  const got = await approve(lb, phone.pass, otherCode + typedSecret, enc("approver key"));
  assert.deepEqual(got.starterPayload, enc("starter key"), "the approver received exactly the starter's payload");
  assert.equal(got.slotId, routed.slotId);
  const answered = await lb.handoffTake({ slotId: routed.slotId, takeSecret: routed.takeSecret }) as { payload: string; tag: string };
  setEdit((path, body) => (path === "handoff/take" ? { status: "ready", pass: (body as { pass?: string }).pass ?? "x", payload: answered.payload, tag: answered.tag } : body));
  await assert.rejects(app.waitForPass(), code("binding_failed"), "the approver's tag names the other slot");
  assert.equal(saved(), undefined);
});

test("a checked wait ends on the device's own clock 5 minutes after the start answer, whatever expiresAt says", async () => {
  const { lb, phone, store, saved, desktop } = await setup();
  let now = 1000;
  const app = createWebClient({ baseUrl: "https://api.example/auth/v1", carrier: "bearer", store, fetch: desktop, pollMs: 2, monotonicNow: () => now });
  const s = await app.startLogin("PC", enc("starter key"));
  await approve(lb, phone.pass, s.qrPayload, enc("approver key"));
  now += 5 * 60_000 + 1;
  await assert.rejects(app.waitForPass(), code("slot_gone"));
  assert.equal(saved(), undefined, "no pass taken for that secret");
});

test("a handoff without a payload stays as before (lbq1, the 8-character code, true)", async () => {
  const { lb, phone, store, desktop } = await setup();
  const app = createWebClient({ baseUrl: "https://api.example/auth/v1", carrier: "bearer", store, fetch: desktop, pollMs: 2 });
  const s = await app.startLogin("PC");
  assert.match(s.qrPayload, /^lbq1:[A-Za-z0-9_-]{22}$/);
  assert.match(s.shortCode, /^[0-9A-Z]{4}-[0-9A-Z]{4}$/);
  const waiting = app.waitForPass();
  const slotId = slotIdFromQr(s.qrPayload)!;
  const a = await lb.handoffApprove(phone.pass, { slotId }) as Record<string, unknown>;
  assert.equal(a.payload, undefined);
  await lb.handoffConfirm(phone.pass, { slotId });
  assert.equal(await waiting, true);
  await assert.rejects(app.startLogin("PC", new Uint8Array(1025)), code("bad_request"));
});

/** A tiny browser for one origin: keeps cookies; [down] makes the next request fail like a lost network. */
function browser(h: ReturnType<typeof createHandler>) {
  const jar = new Map<string, string>();
  const state = { down: 0, edit: undefined as undefined | ((path: string, body: Record<string, unknown>) => Record<string, unknown>), sent: [] as string[] };
  const fetchFn = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    headers.set("origin", "https://app.example");
    if (init.credentials === "include" && jar.size) headers.set("cookie", [...jar].map(([k, v]) => k + "=" + v).join("; "));
    const req = new Request(input, { ...init, headers });
    state.sent.push(new URL(req.url).pathname + " " + (await req.clone().text()));
    if (state.down > 0) { state.down--; throw new TypeError("network down"); }
    let res = (await h.handle(req)) ?? new Response("{}", { status: 404 });
    for (const c of res.headers.getSetCookie()) {
      const [pair, ...attrs] = c.split("; ");
      const [k, v] = pair!.split("=");
      if (attrs.some((a) => a === "Max-Age=0")) jar.delete(k!); else jar.set(k!, v!);
    }
    if (state.edit && res.ok) res = new Response(JSON.stringify(state.edit(new URL(req.url).pathname.replace("/auth/v1/", ""), await res.json() as Record<string, unknown>)), { status: res.status });
    return res;
  }) as typeof fetch;
  return { jar, state, fetchFn };
}

test("cookie carrier (contract 1.17 N1): no cookie before the check; a failed check, also with the server unreachable, leaves no cookie", async () => {
  const { lb, phone } = await setup();
  const h = createHandler(lb, { prefix: "/auth/v1", origins: ["https://app.example"] });
  const ok = browser(h);
  const web = createWebClient({ baseUrl: "https://api.example/auth/v1", fetch: ok.fetchFn, pollMs: 2 });
  const s = await web.startLogin("Chrome", enc("browser key"));
  const waiting = web.waitForPass();
  await approve(lb, phone.pass, s.qrPayload, enc("approver key"));
  assert.deepEqual(await waiting, enc("approver key"));
  assert.ok(ok.jar.get("__Host-lb_pass")?.startsWith("v1."), "the cookie, after the check");
  const takes = ok.state.sent.filter((l) => l.includes("handoff/take"));
  assert.ok(takes.at(-1)!.includes('"accept":true') && !takes.at(-2)!.includes("accept"), "held answer first, then accept");

  for (const unreachable of [false, true]) {
    const bad = browser(h);
    bad.state.edit = (path, body) => (path === "handoff/take" && body.status === "ready" && !("pass" in body) ? { ...body, payload: b64u(enc("server's key")) } : body);
    const w2 = createWebClient({ baseUrl: "https://api.example/auth/v1", fetch: bad.fetchFn, pollMs: 2 });
    const s2 = await w2.startLogin("Chrome", enc("browser key"));
    const wait2 = w2.waitForPass();
    await approve(lb, phone.pass, s2.qrPayload, enc("approver key"));
    if (unreachable) {
      const before = bad.state.sent.length;
      bad.state.edit = (path, body) => {
        if (path === "handoff/take" && body.status === "ready" && !("pass" in body)) { bad.state.down = 1; return { ...body, payload: b64u(enc("server's key")) }; }
        return body;
      };
      void before;
    }
    await assert.rejects(wait2, code("binding_failed"));
    assert.equal(bad.jar.size, 0, unreachable ? "no cookie, the drop never arrived" : "no cookie");
    assert.ok(!bad.state.sent.some((l) => l.includes('"accept":true')), "never accepted");
  }
});

test("a checked LoginStart keeps its secret out of JSON and object spread; a wrapped or embedded lbq2 is not read", async () => {
  const { store, desktop } = await setup();
  const app = createWebClient({ baseUrl: "https://api.example/auth/v1", carrier: "bearer", store, fetch: desktop, pollMs: 2 });
  const s = await app.startLogin("PC", enc("k"));
  const secret = s.qrPayload.slice(-16);
  assert.ok(s.qrPayload.startsWith("lbq2:") && s.shortCode.length === 29, "still readable");
  assert.ok(!JSON.stringify(s).includes(secret) && !JSON.stringify({ ...s }).includes(secret));
  assert.equal(slotIdFromQr("https://product.example/l?q=" + s.qrPayload), undefined);
  assert.equal(slotIdFromQr("see " + s.qrPayload), undefined);
  assert.ok(slotIdFromQr(s.qrPayload));
});
