// Contract 1.34: the web part's leads of Airi's audit of 0.19.1 (NEEDS-VALIDATION.md N05, N06). Run on 0.19.1 first.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createWebClient, LoginBillingClientError, type PassStore } from "./index.js";

const BASE = "https://api.example/auth/v1";
const memory = (initial?: string) => {
  let saved = initial;
  const store: PassStore = { get: async () => saved, set: async (p) => { saved = p; }, delete: async () => { saved = undefined; } };
  return { store, get: () => saved };
};
/** A Response as a runtime gives it after following a redirect to [finalUrl]. */
function answered(body: unknown, finalUrl: string, headers: Record<string, string> = {}, status = 200) {
  const r = new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
  Object.defineProperty(r, "url", { value: finalUrl });
  Object.defineProperty(r, "redirected", { value: finalUrl.startsWith(BASE.slice(0, 20)) ? false : true });
  return r;
}

test("N05: an answer that comes from another origin keeps nothing (renewal header, body pass); every call asks for no redirect", async () => {
  const m = memory("old");
  const inits: RequestInit[] = [];
  let answer = () => answered({}, "https://evil.example/x", { "Login-Billing-Pass": "foreign" });
  const app = createWebClient({ baseUrl: BASE, carrier: "bearer", store: m.store, fetch: (async (_i: RequestInfo | URL, init?: RequestInit) => { inits.push(init ?? {}); return answer(); }) as typeof fetch });
  await app.authorizedRequest("https://api.example/api/me");
  assert.equal(m.get(), "old", "authorizedRequest: a renewal from evil.example is not kept");
  await app.signOut().catch(() => undefined);
  m.store.set("old");
  // handoff/take answered by another origin with a pass in the body
  answer = () => answered({ slotId: "AAAAAAAAAAAAAAAAAAAAAA", takeSecret: "s", qrPayload: "lbq1:AAAAAAAAAAAAAAAAAAAAAA", shortCode: "AAAA-AAAA", checkNumber: "01", expiresAt: new Date(Date.now() + 60_000).toISOString() }, BASE + "/handoff/start");
  await app.startLogin("Desktop");
  answer = () => answered({ status: "ready", pass: "foreign" }, "https://evil.example/take", { "Login-Billing-Pass": "foreign2" });
  await m.store.delete();
  await assert.rejects(app.waitForPass(), (e: unknown) => e instanceof LoginBillingClientError);
  assert.equal(m.get(), undefined, "waitForPass: a body pass from evil.example is not kept");
  assert.ok(inits.length > 0 && inits.every((i) => i.redirect === "manual"), "every call: redirect manual");
});

test("N06: a renewal is kept only while the pass it was sent with is still the current one (1.15)", async () => {
  // Case 1: a handoff take stores B while a request sent with A is in flight; its answer renews A.
  const m = memory("A");
  let hold: ((r: Response) => void) | undefined;
  const app = createWebClient({ baseUrl: BASE, carrier: "bearer", store: m.store, fetch: (async (input: RequestInfo | URL) => {
    const u = String(input);
    if (u.endsWith("/api/me")) return new Promise<Response>((r) => { hold = r; });
    if (u.endsWith("/handoff/start")) return answered({ slotId: "AAAAAAAAAAAAAAAAAAAAAA", takeSecret: "s", qrPayload: "lbq1:AAAAAAAAAAAAAAAAAAAAAA", shortCode: "AAAA-AAAA", checkNumber: "01", expiresAt: new Date(Date.now() + 60_000).toISOString() }, u);
    if (u.endsWith("/handoff/take")) return answered({ status: "ready", pass: "B" }, u);
    if (u.endsWith("/signout")) return answered({ ok: true }, u);
    return answered({}, u);
  }) as typeof fetch });
  const inFlight = app.authorizedRequest("/api/me");
  await new Promise((r) => setTimeout(r, 5));
  await app.startLogin("Desktop");
  await app.waitForPass();
  assert.equal(m.get(), "B");
  hold!(answered({}, "https://api.example/api/me", { "Login-Billing-Pass": "A2" }));
  await inFlight;
  assert.equal(m.get(), "B", "the late renewal of A does not replace B");
  // Case 2: a sign-out completes while a request sent with B is in flight; its answer renews B.
  const inFlight2 = app.authorizedRequest("/api/me");
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(await app.signOut(), "delivered");
  hold!(answered({}, "https://api.example/api/me", { "Login-Billing-Pass": "B2" }));
  await inFlight2;
  assert.equal(m.get(), undefined, "a late renewal does not put a pass back after the sign-out");
});
