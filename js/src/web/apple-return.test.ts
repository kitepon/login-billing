// Contract 1.46: the library's static Apple return page (pages/apple-return.html). It hands the fragment only to 127.0.0.1 on the port and path in state.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

type Posted = { action: string; method: string; fields: Record<string, string> };
const html = readFileSync(new URL("../../../pages/apple-return.html", import.meta.url), "utf8");
const script = html.match(/<script>([\s\S]*?)<\/script>/)![1]!;

/** Runs the page with this fragment; answers what it posted (or null) and what it showed. */
function open(fragment: string) {
  const out: { posted: Posted | null } = { posted: null };
  let replaced = "";
  const message = { textContent: "" };
  const form = { method: "", action: "", children: [] as { name: string; value: string }[], appendChild(i: { name: string; value: string }) { this.children.push(i); }, submit() { out.posted = { action: this.action, method: this.method, fields: Object.fromEntries(this.children.map((c) => [c.name, c.value])) }; } };
  const document = { getElementById: () => message, createElement: (t: string): unknown => (t === "form" ? form : { type: "", name: "", value: "" }), body: { appendChild() {} } };
  runInNewContext(script, { URLSearchParams, location: { hash: "#" + fragment, pathname: "/apple-return.html" }, history: { replaceState: (_s: unknown, _t: string, url?: string) => { replaced = url ?? ""; } }, document });
  return { posted: out.posted, shown: message.textContent, replaced };
}

const tok = "abcdefghijklmnopqrstuv";

test("1.46 apple-return: a good state posts id_token and state to 127.0.0.1:port/token, and clears the fragment", () => {
  const r = open(`code=c1&id_token=T.T.T&state=${tok}.47123`);
  assert.deepEqual(r.posted, { action: `http://127.0.0.1:47123/${tok}`, method: "POST", fields: { id_token: "T.T.T", state: `${tok}.47123` } });
  assert.equal(r.replaced, "/apple-return.html");
});

test("1.46 apple-return: Apple's error is shown and passed on; the code is never posted", () => {
  const r = open(`error=user_cancelled_authorize&state=${tok}.47123`);
  assert.equal(r.posted!.fields.error, "user_cancelled_authorize");
  assert.ok(!("code" in r.posted!.fields));
  assert.match(r.shown, /Apple: user_cancelled_authorize/);
});

test("1.46 apple-return: a state that does not fit posts nothing (no other host, no low port, no odd path)", () => {
  for (const state of ["", "short.47123", `${tok}.80`, `${tok}.70000`, `${tok}.47123/x`, `../${tok}.47123`, `${tok}@evil.example.47123`]) {
    const r = open(`id_token=T.T.T&error=invalid_request&state=${encodeURIComponent(state)}`);
    assert.equal(r.posted, null, state);
    assert.match(r.shown, /Apple: invalid_request\. This page only returns a sign-in/);
  }
});

test("1.46 apple-return: an error that is not Apple's word is shown as unknown, never as given", () => {
  const r = open(`error=${encodeURIComponent("<b>x</b>")}&state=bad`);
  assert.match(r.shown, /Apple: unknown/);
});
