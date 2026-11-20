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
  const phone = await lb.signIn({ provider: "apple", idToken: await idToken(rsa.pair.privateKey, { iss: "https://appleid.apple.com", aud: "b", sub: SUB, exp: Math.floor(Date.now() / 1000) + 600 }) });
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
  const a = await lb.handoffApprove(phone.pass, { slotId });
  assert.equal(a.checkNumber, s.checkNumber);
  await lb.handoffConfirm(phone.pass, { slotId });
  assert.equal(await waiting, true);
  assert.equal(await web.pass(), undefined, "HttpOnly: not readable");
  assert.ok(jar.get("lb_pass")?.startsWith("v1."));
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
  await app.signOut();
  assert.equal(saved, undefined);
  await assert.rejects(app.waitForPass(), (e: unknown) => e instanceof LoginBillingClientError && e.code === "slot_gone");
  assert.throws(() => createWebClient({ baseUrl: "x", carrier: "bearer" }));
});
