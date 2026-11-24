import { test } from "node:test";
import assert from "node:assert/strict";
import { createWebClient, qrSvg, slotIdFromQr, LoginBillingClientError, type PassStore } from "./index.js";
import { createLoginBilling, createHandler, MemoryStorage } from "../server/index.js";
import { fakeFetch, idToken, json, rsaKeys, SUB } from "../testing/fixtures.js";

const rsa = await rsaKeys();

async function setup() {
  const f = fakeFetch([(u) => u.host === "appleid.apple.com" ? json({ keys: [{ ...rsa.jwk, kid: "kid1" }] }) : undefined]);
  const lb = createLoginBilling({ signIn: { apple: ["b"] }, products: [{ productId: "m", store: "apple", kind: "subscription" }], kKey: new Uint8Array(32).fill(1), passKeys: { current: { id: "k1", key: new Uint8Array(32).fill(2) } }, storage: new MemoryStorage(), billing: "off", fetch: f.fetch });
  const h = createHandler(lb, { prefix: "/auth/v1", origins: ["https://app.example"] });
  const { nonce } = await lb.signInNonce();
  const hashed = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(nonce))).toString("hex");
  const phone = await lb.signIn({ provider: "apple", idToken: await idToken(rsa.pair.privateKey, { iss: "https://appleid.apple.com", aud: "b", sub: SUB, exp: Math.floor(Date.now() / 1000) + 600, nonce: hashed }), nonce });
  // A tiny browser: keeps cookies for the API origin and sends Origin like a page on app.example would.
  const jar = new Map<string, string>();
  const browserFetch = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    headers.set("origin", "https://app.example");
    if (init.credentials === "include" && jar.size) headers.set("cookie", [...jar].map(([k, v]) => k + "=" + v).join("; "));
    const req = new Request(input, { ...init, headers });
    const res = (await h.handle(req)) ?? await (async () => {
      try { const me = await h.authenticate(req); return new Response(JSON.stringify({ k: me.k }), { headers: me.headers }); }
      catch (e) { return h.errorResponse((e as { code: "pass_invalid" }).code); }
    })();
    for (const c of res.headers.getSetCookie()) {
      const [pair, ...attrs] = c.split("; ");
      const [k, v] = pair!.split("=");
      if (attrs.some((a) => a === "Max-Age=0")) jar.delete(k!); else jar.set(k!, v!);
    }
    return res;
  }) as typeof fetch;
  return { lb, h, phone, browserFetch, jar };
}

test("browser: QR login, cookie pass, authorized request, sign-out", async () => {
  const { lb, phone, browserFetch, jar } = await setup();
  const web = createWebClient({ baseUrl: "https://api.example/auth/v1", fetch: browserFetch, pollMs: 5 });
  const s = await web.startLogin("Chrome on Linux");
  assert.match(s.checkNumber, /^\d{2}$/);
  assert.match(qrSvg(s.qrPayload), /^<svg[^>]*viewBox/);
  const waiting = web.waitForPass();
  const slotId = slotIdFromQr(s.qrPayload)!;
  const a = (await lb.handoffApprove(phone.pass, { slotId })) as { checkNumber: string };
  assert.equal(a.checkNumber, s.checkNumber);
  await lb.handoffConfirm(phone.pass, { slotId });
  assert.equal(await waiting, true);
  assert.equal(await web.pass(), undefined, "HttpOnly: not readable");
  assert.ok(jar.get("__Host-lb_pass")?.startsWith("v1."));
  const me = await web.authorizedRequest("https://api.example/api/me");
  assert.equal(((await me.json()) as { k: string }).k, phone.k);
  await web.signOut();
  assert.equal(jar.size, 0);
});

test("desktop: bearer pass kept in the product's store; slot end is reported", async () => {
  const { lb, phone, h } = await setup();
  let saved: string | undefined;
  const store: PassStore = { get: async () => saved, set: async (p) => { saved = p; }, delete: async () => { saved = undefined; } };
  const desktopFetch = (async (input: RequestInfo | URL, init?: RequestInit) => (await h.handle(new Request(input, init))) ?? new Response("", { status: 404 })) as typeof fetch;
  const app = createWebClient({ baseUrl: "https://api.example/auth/v1", carrier: "bearer", store, fetch: desktopFetch, pollMs: 5 });
  const s = await app.startLogin("Windows app");
  const waiting = app.waitForPass();
  await lb.handoffApprove(phone.pass, { shortCode: s.shortCode });
  await lb.handoffConfirm(phone.pass, { slotId: slotIdFromQr(s.qrPayload)! });
  await waiting;
  assert.equal((await lb.check(saved!)).k, phone.k);
  assert.equal(await app.signOut(), "delivered");
  assert.equal(saved, undefined);
  await assert.rejects(app.waitForPass(), (e: unknown) => e instanceof LoginBillingClientError && e.code === "slot_gone");
  assert.throws(() => createWebClient({ baseUrl: "x", carrier: "bearer" }));
});

test("web client: https only, base origin only, abort, transient errors, offline sign-out signs out (1.31)", async () => {
  assert.throws(() => createWebClient({ baseUrl: "http://api.example/auth/v1" }));
  assert.ok(createWebClient({ baseUrl: "http://localhost:8787/auth/v1" }));
  const { lb, phone, h } = await setup();
  let saved: string | undefined = "PASS";
  const store: PassStore = { get: async () => saved, set: async (p) => { saved = p; }, delete: async () => { saved = undefined; } };
  const sent: string[] = [];
  let failNext = 0;
  let offline = false;
  const desktopFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init);
    sent.push(new URL(req.url).origin);
    if (offline) throw new TypeError("network down");
    if (failNext > 0) { failNext--; return new Response('{"error":"internal"}', { status: 500 }); }
    return (await h.handle(req)) ?? new Response("{}", { status: 200 });
  }) as typeof fetch;
  const app = createWebClient({ baseUrl: "https://api.example/auth/v1", carrier: "bearer", store, fetch: desktopFetch, pollMs: 2 });
  await assert.rejects(app.authorizedRequest("https://evil.example/steal"), (e: unknown) => e instanceof LoginBillingClientError && e.code === "bad_request");
  assert.ok(!sent.includes("https://evil.example"), "nothing sent to another origin");
  await app.authorizedRequest("/api/me");
  const s = await app.startLogin("Desktop");
  failNext = 2;
  const waiting = app.waitForPass();
  await new Promise((r) => setTimeout(r, 20));
  await lb.handoffApprove(phone.pass, { shortCode: s.shortCode });
  await lb.handoffConfirm(phone.pass, { slotId: slotIdFromQr(s.qrPayload)! });
  assert.equal(await waiting, true, "two 500s did not drop the slot");
  const own = saved!;
  offline = true;
  assert.ok(own);
  assert.equal(await app.signOut(), "not_delivered");
  assert.equal(saved, undefined, "1.31: an offline sign-out signs out");
  offline = false;
  const before = sent.length;
  assert.equal(await app.signOut(), "delivered", "no pass: nothing was due");
  assert.equal(sent.length, before, "and nothing is sent");
  const s2 = await app.startLogin("Desktop");
  const ctl = new AbortController();
  const w2 = app.waitForPass(ctl.signal);
  ctl.abort();
  await assert.rejects(w2);
  await lb.handoffApprove(phone.pass, { shortCode: s2.shortCode });
  await lb.handoffConfirm(phone.pass, { slotId: slotIdFromQr(s2.qrPayload)! });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(saved, undefined, "nothing stored after the abort");
});

test("own HTTP stack: passHeader for the base origin only; noteResponse keeps a renewal, drops a dead pass, ignores foreign and stale answers", async () => {
  let saved: string | undefined = "P1";
  const store: PassStore = { get: async () => saved, set: async (p) => { saved = p; }, delete: async () => { saved = undefined; } };
  const app = createWebClient({ baseUrl: "https://api.example/auth/v1", carrier: "bearer", store });
  assert.equal(await app.passHeader("https://api.example/items"), "Bearer P1");
  assert.equal(await app.passHeader("https://evil.example/items"), undefined);
  await app.noteResponse("https://evil.example/x", 200, new Headers({ "Login-Billing-Pass": "EVIL" }));
  assert.equal(saved, "P1");
  await app.noteResponse("https://api.example/items", 200, new Headers({ "Login-Billing-Pass": "P2" }), undefined, "Bearer P1");
  assert.equal(saved, "P2");
  await app.noteResponse("https://api.example/items", 200, new Headers({ "Login-Billing-Pass": "STALE" }), undefined, "Bearer P1");
  assert.equal(saved, "P2");
  await app.noteResponse("https://evil.example/x", 401, new Headers(), "pass_refused");
  assert.equal(saved, "P2");
  await app.noteResponse("https://api.example/items", 401, new Headers(), "pass_refused", "Bearer P2");
  assert.equal(saved, undefined);
  const browser = createWebClient({ baseUrl: "https://api.example/auth/v1" });
  assert.equal(await browser.passHeader("https://api.example/items"), undefined, "cookie mode: the browser carries the pass");
});

test("1.31: a bearer sign-out always signs out and says whether the server was told; the cookie carrier keeps its error", async () => {
  const { lb, phone, h, browserFetch, jar } = await setup();
  let saved: string | undefined;
  const store: PassStore = { get: async () => saved, set: async (p) => { saved = p; }, delete: async () => { saved = undefined; } };
  let answer: (() => Promise<Response>) | undefined;
  const desktopFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init);
    if (answer && new URL(req.url).pathname.endsWith("/signout")) return answer();
    return (await h.handle(req)) ?? new Response("{}", { status: 404 });
  }) as typeof fetch;
  const app = createWebClient({ baseUrl: "https://api.example/auth/v1", carrier: "bearer", store, fetch: desktopFetch, pollMs: 2 });
  for (const [status, error, result] of [[500, "internal", "not_delivered"], [429, "rate_limited", "not_delivered"], [401, "pass_refused", "delivered"]] as const) {
    saved = "PASS";
    answer = async () => new Response(JSON.stringify({ error }), { status });
    assert.equal(await app.signOut(), result, status + " " + error);
    assert.equal(saved, undefined, status + ": signed out");
  }

  // A sign-in that lands while an undelivered sign-out is on its way is left as it is.
  saved = "OLD";
  const s = await app.startLogin("Desktop");
  const waiting = app.waitForPass();
  answer = async () => {
    await lb.handoffApprove(phone.pass, { shortCode: s.shortCode });
    await lb.handoffConfirm(phone.pass, { slotId: slotIdFromQr(s.qrPayload)! });
    await waiting;
    return new Response('{"error":"internal"}', { status: 503 });
  };
  assert.equal(await app.signOut(), "not_delivered");
  assert.ok(saved && saved !== "OLD", "the new sign-in stays");

  // A record that cannot be removed: the store's error, and the device is not signed out.
  const stuck = createWebClient({ baseUrl: "https://api.example/auth/v1", carrier: "bearer", fetch: desktopFetch,
    store: { get: async () => "PASS", set: async () => {}, delete: async () => { throw new Error("pass_store_unavailable"); } } });
  answer = async () => new Response('{"ok":true}');
  await assert.rejects(stuck.signOut(), /pass_store_unavailable/);

  // Cookie: only the server can remove the HttpOnly cookie, so an unreached sign-out still throws and the cookie stays.
  const web = createWebClient({ baseUrl: "https://api.example/auth/v1", fetch: browserFetch, pollMs: 5 });
  const c = await web.startLogin("Chrome");
  const cw = web.waitForPass();
  await lb.handoffApprove(phone.pass, { slotId: slotIdFromQr(c.qrPayload)! });
  await lb.handoffConfirm(phone.pass, { slotId: slotIdFromQr(c.qrPayload)! });
  await cw;
  const offline = createWebClient({ baseUrl: "https://api.example/auth/v1", fetch: (async () => { throw new TypeError("network down"); }) as typeof fetch });
  await assert.rejects(offline.signOut(), (e: unknown) => e instanceof LoginBillingClientError && e.code === "unreachable");
  assert.ok(jar.get("__Host-lb_pass"), "the cookie is still there");
  assert.equal(await web.signOut(), "delivered");
  assert.equal(jar.size, 0);
});

test("1.49 LOCAL_GUIDANCE: the texts are vectors/guidance.json word for word", async () => {
  const { readFileSync } = await import("node:fs");
  const { LOCAL_GUIDANCE } = await import("./index.js");
  const v = JSON.parse(readFileSync(new URL("../../../vectors/guidance.json", import.meta.url), "utf8"));
  assert.deepEqual({ qr: LOCAL_GUIDANCE.qr, start: LOCAL_GUIDANCE.start }, { qr: v.qr, start: v.start });
});
