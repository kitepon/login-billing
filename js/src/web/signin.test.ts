import { test } from "node:test";
import assert from "node:assert/strict";
import { BrowserError, signInApple, signInGoogle } from "./index.js";
import { readGoogleFragment } from "./signin.js";

const code = (c: string) => (e: unknown) => e instanceof BrowserError && e.code === c;

test("the fragment the Google popup returns: the id_token when the state is ours; another state or an error is refused", () => {
  assert.equal(readGoogleFragment("#id_token=a.b.c&state=S&authuser=0", "S"), "a.b.c");
  assert.throws(() => readGoogleFragment("#id_token=a.b.c&state=T", "S"), code("state_mismatch"));
  assert.throws(() => readGoogleFragment("#error=access_denied&state=S", "S"), code("sign_in_failed"));
  assert.throws(() => readGoogleFragment("", "S"), code("state_mismatch"));
});

function withWindow<T>(open: (url: string) => unknown, f: () => Promise<T>) {
  const g = globalThis as Record<string, unknown>;
  const was = g.window;
  g.window = { open, location: { origin: "https://app.example.com" } };
  return f().finally(() => { g.window = was; });
}

test("signInGoogle asks accounts.google.com for an id_token with scope openid, the nonce, a state and the account chooser; a blocked popup is popup_blocked", async () => {
  let asked: URL | undefined;
  await withWindow((url) => { asked = new URL(url); return null; }, () => assert.rejects(signInGoogle({ clientId: "web-id", redirectUri: "https://app.example.com/login" }, "N"), code("popup_blocked")));
  assert.equal(asked!.origin + asked!.pathname, "https://accounts.google.com/o/oauth2/v2/auth");
  const q = asked!.searchParams;
  assert.deepEqual([q.get("client_id"), q.get("redirect_uri"), q.get("response_type"), q.get("scope"), q.get("nonce"), q.get("prompt")], ["web-id", "https://app.example.com/login", "id_token", "openid", "N", "select_account"]);
  assert.equal(q.get("state")!.length, 22);
});

test("signInGoogle resolves with the token once the popup is back on the page's origin, and closes it; a closed popup is popup_closed", async () => {
  let state = "";
  let closed = 0;
  const popup = { closed: false, close() { closed++; }, location: { get origin(): string { throw new Error("cross-origin"); }, hash: "" } as { origin: string; hash: string } };
  const token = withWindow((url) => { state = new URL(url).searchParams.get("state")!; return popup; }, () => signInGoogle({ clientId: "c", redirectUri: "https://app.example.com/login" }, "N"));
  await new Promise((r) => setTimeout(r, 450)); // still on Google: nothing yet
  popup.location = { origin: "https://app.example.com", hash: "#id_token=h.p.s&state=" + state };
  assert.equal(await token, "h.p.s");
  assert.equal(closed, 1);
  const gone = { closed: true, close() {}, location: { origin: "https://accounts.google.com", hash: "" } };
  await withWindow(() => gone, () => assert.rejects(signInGoogle({ clientId: "c", redirectUri: "r" }, "N"), code("popup_closed")));
});

test("signInApple: init with usePopup, the nonce and no scope, then the token of signIn; a closed popup and a wrong state are refused", async () => {
  const g = globalThis as Record<string, unknown>;
  let init: Record<string, unknown> | undefined;
  let next: () => Promise<unknown> = async () => ({ authorization: { id_token: "h.p.s" } });
  g.AppleID = { auth: { init: (o: Record<string, unknown>) => { init = o; }, signIn: () => next() } };
  try {
    next = async () => ({ authorization: { id_token: "h.p.s", state: (init!.state as string) } });
    assert.equal(await signInApple({ clientId: "svc", redirectUri: "https://app.example.com/login" }, "N"), "h.p.s");
    assert.equal(init!.clientId, "svc");
    assert.equal(init!.redirectURI, "https://app.example.com/login");
    assert.equal(init!.nonce, "N");
    assert.equal(init!.usePopup, true);
    assert.ok(!("scope" in init!));
    assert.equal((init!.state as string).length, 22);
    next = async () => { throw { error: "popup_closed_by_user" }; };
    await assert.rejects(signInApple({ clientId: "svc", redirectUri: "r" }, "N"), code("popup_closed"));
    next = async () => ({ authorization: { id_token: "h.p.s", state: "other" } });
    await assert.rejects(signInApple({ clientId: "svc", redirectUri: "r" }, "N"), code("state_mismatch"));
    next = async () => ({ authorization: { id_token: "h.p.s" } }); // 1.59: no state is no result of ours
    await assert.rejects(signInApple({ clientId: "svc", redirectUri: "r" }, "N"), code("state_mismatch"));
    delete g.AppleID;
    await assert.rejects(signInApple({ clientId: "svc", redirectUri: "r" }, "N"), code("apple_js_missing"));
  } finally {
    delete g.AppleID;
  }
});
