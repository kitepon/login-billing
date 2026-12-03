import { test } from "node:test";
import assert from "node:assert/strict";
import { BrowserError } from "./index.js";
import { authorizeUrl, startRedirect, takeRedirect, type RedirectOptions } from "./signin.js";
import { fakeHost, asked, giveToken } from "./host.test.js";

const code = (c: string) => (e: unknown) => e instanceof BrowserError && e.code === c;
const G: RedirectOptions = { provider: "google", clientId: "web-id", redirectUri: "https://app.example.com/login" };
const A: RedirectOptions = { provider: "apple", clientId: "svc.id", redirectUri: "https://app.example.com/login" };
const KEY = "login-billing:web:x";

test("Google: the same tab goes to accounts.google.com for an id_token with scope openid, the nonce, a 22-char state and the account chooser", () => {
  const h = fakeHost();
  startRedirect(h, KEY, G, "request", "N", {});
  const u = new URL(h.assigned[0]!);
  assert.equal(u.origin + u.pathname, "https://accounts.google.com/o/oauth2/v2/auth");
  const q = u.searchParams;
  assert.deepEqual([q.get("client_id"), q.get("redirect_uri"), q.get("response_type"), q.get("scope"), q.get("nonce"), q.get("prompt")], ["web-id", "https://app.example.com/login", "id_token", "openid", "N", "select_account"]);
  assert.equal(q.get("state")!.length, 22);
  assert.ok(!q.has("response_mode"));
  const rec = JSON.parse(h.store.get(KEY)!);
  assert.deepEqual([rec.kind, rec.provider, rec.nonce, rec.state, rec.at], ["request", "google", "N", q.get("state"), h.t]);
});

test("Apple: response_type is code%20id_token (a space as %20, never +), response_mode fragment, state, nonce, NO scope, and no Apple script", () => {
  const url = authorizeUrl(A, "N", "S");
  assert.ok(url.startsWith("https://appleid.apple.com/auth/authorize?"));
  assert.ok(url.includes("response_type=code%20id_token"), url);
  assert.ok(!url.includes("+"), url);
  const q = new URL(url).searchParams;
  assert.deepEqual([q.get("client_id"), q.get("redirect_uri"), q.get("response_mode"), q.get("state"), q.get("nonce")], ["svc.id", "https://app.example.com/login", "fragment", "S", "N"]);
  assert.ok(!q.has("scope") && !q.has("prompt"));
  assert.equal((globalThis as Record<string, unknown>).AppleID, undefined);
});

test("a redirect address of another origin (or no address, or another provider) is refused before anything is stored or opened", () => {
  for (const [o, c] of [
    [{ ...G, redirectUri: "https://evil.example.com/login" }, "redirect_uri_invalid"],
    [{ ...G, redirectUri: "http://app.example.com/login" }, "redirect_uri_invalid"],
    [{ ...G, redirectUri: "/login" }, "redirect_uri_invalid"],
    [{ ...G, clientId: "" }, "redirect_uri_invalid"],
    [{ ...G, provider: "github" as "google" }, "provider_invalid"],
  ] as [RedirectOptions, string][]) {
    const h = fakeHost();
    assert.throws(() => startRedirect(h, KEY, o, "request", "N", {}), code(c));
    assert.deepEqual([h.store.size, h.assigned.length], [0, 0]);
  }
});

test("a new start replaces a stale record", () => {
  const h = fakeHost();
  startRedirect(h, KEY, G, "request", "N1", { a: 1 });
  startRedirect(h, KEY, A, "request", "N2", { a: 2 });
  const rec = JSON.parse(h.store.get(KEY)!);
  assert.deepEqual([rec.nonce, rec.provider, rec.a, h.store.size], ["N2", "apple", 2, 1]);
});

test("the return: the token from the fragment; the fragment leaves the address and the record is removed (single use); the extra fields come back", () => {
  const h = fakeHost();
  startRedirect(h, KEY, G, "request", "N", { id: "I" });
  giveToken(h, "a.b.c", "&authuser=0&code=ignored");
  const r = takeRedirect<{ id: string }>(h, KEY, "request");
  assert.ok(typeof r === "object");
  assert.equal((r as { token: string }).token, "a.b.c");
  assert.equal((r as { rec: { id: string } }).rec.id, "I");
  assert.deepEqual(h.replaced, ["/login"]);
  assert.equal(h.location.hash, "");
  assert.equal(h.store.size, 0);
  assert.equal(takeRedirect(h, KEY, "request"), undefined, "a second look finds nothing");
});

test("Apple's code in the fragment is never read; only state and id_token", () => {
  const h = fakeHost();
  startRedirect(h, KEY, A, "request", "N", {});
  h.location.hash = "#code=APPLECODE&id_token=h.p.s&state=" + asked(h).get("state");
  const r = takeRedirect(h, KEY, "request") as { token: string };
  assert.equal(r.token, "h.p.s");
});

test("the token is read from the fragment only: one in the query is no return (the record goes, nothing is read)", () => {
  const h = fakeHost();
  startRedirect(h, KEY, G, "request", "N", {});
  h.location.search = "?id_token=a.b.c&state=" + asked(h).get("state");
  assert.equal(takeRedirect(h, KEY, "request"), "exit");
  assert.equal(h.store.size, 0);
});

test("the fragment is removed before anything throws, and the record is already gone: state_mismatch, sign_in_failed, sign_in_cancelled, sign_in_timeout", () => {
  const cases: [string, string, (h: ReturnType<typeof fakeHost>) => void][] = [
    ["state_mismatch", "wrong state", (h) => { h.location.hash = "#id_token=a.b.c&state=OTHER"; }],
    ["state_mismatch", "no state", (h) => { h.location.hash = "#id_token=a.b.c"; }],
    ["sign_in_failed", "no id_token", (h) => { h.location.hash = "#state=" + asked(h).get("state"); }],
    ["sign_in_failed", "other error", (h) => { h.location.hash = "#error=server_error&state=" + asked(h).get("state"); }],
    ["sign_in_cancelled", "google denied", (h) => { h.location.hash = "#error=access_denied&state=" + asked(h).get("state"); }],
    ["sign_in_cancelled", "apple cancelled", (h) => { h.location.hash = "#error=user_cancelled_authorize&state=" + asked(h).get("state"); }],
    ["sign_in_timeout", "10 minutes", (h) => { giveToken(h, "a.b.c"); h.t += 600_001; }],
  ];
  for (const [c, why, back] of cases) {
    const h = fakeHost();
    startRedirect(h, KEY, G, "request", "N", {});
    back(h);
    assert.throws(() => takeRedirect(h, KEY, "request"), code(c), why);
    assert.deepEqual([h.replaced, h.location.hash, h.store.size], [["/login"], "", 0], why);
  }
  const h = fakeHost();
  startRedirect(h, KEY, G, "request", "N", {});
  giveToken(h, "a.b.c");
  h.t += 600_000; // exactly ten minutes still counts
  assert.ok(typeof takeRedirect(h, KEY, "request") === "object");
});

test("a provider's error with its state may come in the query when the fragment is empty", () => {
  const h = fakeHost();
  startRedirect(h, KEY, G, "request", "N", {});
  h.location.search = "?error=access_denied&state=" + asked(h).get("state");
  assert.throws(() => takeRedirect(h, KEY, "request"), code("sign_in_cancelled"));
  assert.equal(h.store.size, 0);
});

test("Back from the provider (no state, id_token or error): the record is removed and 'exit' is answered, no throw, the address untouched", () => {
  const h = fakeHost();
  startRedirect(h, KEY, G, "request", "N", {});
  assert.equal(takeRedirect(h, KEY, "request"), "exit");
  assert.deepEqual([h.store.size, h.replaced.length], [0, 0]);
});

test("no record: nothing is touched; a record of another kind is left alone; a broken record is removed", () => {
  const h = fakeHost();
  h.location.hash = "#id_token=a.b.c&state=S";
  assert.equal(takeRedirect(h, KEY, "request"), undefined);
  assert.deepEqual([h.replaced.length, h.location.hash], [0, "#id_token=a.b.c&state=S"], "the address stays: it is not ours");
  startRedirect(h, KEY, G, "recover", "N", {});
  assert.equal(takeRedirect(h, KEY, "request"), undefined);
  assert.equal(h.store.size, 1);
  h.store.set(KEY, "{not json");
  assert.equal(takeRedirect(h, KEY, "request"), "exit");
  assert.equal(h.store.size, 0);
});
