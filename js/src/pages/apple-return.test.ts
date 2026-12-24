// Contract 1.46: the library's static Apple return page (pages/apple-return.html). It hands the fragment only to 127.0.0.1 on the port and path in state.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path, { join } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { after } from "node:test";
import { runInNewContext } from "node:vm";

type Posted = { action: string; method: string; fields: Record<string, string> };
const html = readFileSync(new URL("../../../pages/apple-return.html", import.meta.url), "utf8");
const script = html.match(/<script>([\s\S]*?)<\/script>/)![1]!;

/** Runs the page with this fragment; answers what it posted (or null) and what it put into the page (all a person could see). */
function open(fragment: string) {
  const out: { posted: Posted | null } = { posted: null };
  let replaced = "";
  const added: unknown[] = [];
  const form = { method: "", action: "", children: [] as { name: string; value: string }[], appendChild(i: { name: string; value: string }) { this.children.push(i); }, submit() { out.posted = { action: this.action, method: this.method, fields: Object.fromEntries(this.children.map((c) => [c.name, c.value])) }; } };
  const document = { createElement: (t: string): unknown => (t === "form" ? form : { type: "", name: "", value: "" }), body: { appendChild(n: unknown) { added.push(n); } } };
  runInNewContext(script, { URLSearchParams, location: { hash: "#" + fragment, pathname: "/apple-return.html" }, history: { replaceState: (_s: unknown, _t: string, url?: string) => { replaced = url ?? ""; } }, document });
  const hidden = form.children.every((c) => (c as { type?: string }).type === "hidden");
  // the only thing that may enter the page is the form, its inputs hidden
  return { posted: out.posted, shown: added.filter((n) => n !== form || !hidden), added: added.length, replaced };
}

const tok = "abcdefghijklmnopqrstuv";

test("1.46 apple-return: a good state posts id_token and state to 127.0.0.1:port/token, and clears the fragment", () => {
  const r = open(`code=c1&id_token=T.T.T&state=${tok}.47123`);
  assert.deepEqual(r.posted, { action: `http://127.0.0.1:47123/${tok}`, method: "POST", fields: { id_token: "T.T.T", state: `${tok}.47123` } });
  assert.equal(r.replaced, "/apple-return.html");
});

test("1.46 apple-return: Apple's error is handed to the app, never shown by the page; Apple's code is never posted", () => {
  const r = open(`code=c1&error=user_cancelled_authorize&state=${tok}.47123`);
  assert.deepEqual(r.posted!.fields, { state: `${tok}.47123`, error: "user_cancelled_authorize" });
  assert.equal(r.added, 1);
  assert.deepEqual(r.shown, []);
});

test("1.46 apple-return: a state that does not fit posts nothing and the page stays blank (no other host, no low port, no odd path)", () => {
  for (const state of ["", "short.47123", `${tok}.80`, `${tok}.70000`, `${tok}.47123/x`, `../${tok}.47123`, `${tok}@evil.example.47123`]) {
    const r = open(`id_token=T.T.T&error=invalid_request&state=${encodeURIComponent(state)}`);
    assert.equal(r.posted, null, state);
    assert.equal(r.added, 0, state);
  }
});

test("1.46 apple-return: the page holds no visible text, only its script", () => {
  const body = html.match(/<body>([\s\S]*)<\/body>/)![1]!;
  assert.equal(body.replace(/<script>[\s\S]*<\/script>/, "").trim(), "");
});

test("1.48 apple-return: the page carries its own CSP: no source but its one script (by this script's hash), forms only to 127.0.0.1", async () => {
  const csp = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/)![1]!;
  const hash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(script))).toString("base64");
  assert.equal(csp, `default-src 'none'; script-src 'sha256-${hash}'; form-action http://127.0.0.1:*; base-uri 'none'`);
  assert.equal(html.match(/<script/g)!.length, 1);
});

test("1.49 site files: the association files name each product's app and its /join/<app id> path; the join page has no program and no form", () => {
  const site = (p: string) => readFileSync(new URL("../../../pages/" + p, import.meta.url), "utf8");
  const aasa = JSON.parse(site(".well-known/apple-app-site-association"));
  for (const d of aasa.applinks.details) {
    const appId = (d.appIDs[0] as string).replace(/^[A-Z0-9]{10}\./, "");
    // the join path is the app id the product gives the library: the bundle id, or its last word (olremotewindow)
    const join = [appId, appId.split(".").at(-1)!].find((x) => d.components[0]["/"] === `/join/${x}`);
    assert.ok(join, appId);
    assert.deepEqual(d.components, [{ "/": `/join/${join}` }, { "/": `/join/${join}/*` }], appId);
  }
  const links = JSON.parse(site(".well-known/assetlinks.json"));
  for (const l of links) {
    // 1.76: every product carries both: handle_all_urls opens the join links, get_login_creds is what Chrome's Auth Tab verifies the redirect host with.
    assert.deepEqual(l.relation, ["delegate_permission/common.handle_all_urls", "delegate_permission/common.get_login_creds"]);
    for (const f of l.target.sha256_cert_fingerprints) assert.match(f, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  }
  assert.match(site("_headers"), /^\/\.well-known\/apple-app-site-association\n  Content-Type: application\/json\n$/);
  assert.equal(site("_redirects"), "/join/* /join/ 200\n");
});

test("the join page: all 43 locales in one static page, ja and en open, no program, no form, no request", () => {
  const join = readFileSync(path.join(built, "join/index.html"), "utf8");
  assert.doesNotMatch(join, /<(?:script|form|input|svg|canvas|iframe)\b|https?:\/\/(?!kitepon\.dev\/")|\{\{/i);
  assert.match(join, /content="default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'"/);
  assert.match(join, /<meta name="robots" content="noindex">/);
  assert.deepEqual(join.match(/<img\b[^>]*>/g), ['<img src="/assets/kitepon-dev-on-night.png" alt="kitepon.dev" width="93" height="28">']); // the wordmark is the site's own file
  assert.deepEqual(join.match(/<link\b[^>]*>/g), ['<link rel="icon" href="data:,">']); // no request: the icon is empty data
  assert.equal(join.match(/<h2>/g)!.length, 3 * 43);
  assert.equal(join.match(/<details lang="[^"]+" dir="ltr"><summary>[^<]+<\/summary>/g)!.length, 41);
  assert.deepEqual([...join.matchAll(/<h2>([^<]+)<\/h2>/g)].slice(0, 6).map((m) => m[1]), [
    "ブラウザでこのページが開いたとき",
    "承認後に受け取ったリンク",
    "元のQRコードや参加コードを使う場合",
    "If your browser opened this page",
    "If you received this link after approval",
    "If you have the original QR or join code",
  ]);
  assert.match(join, /参加コードを表示した端末に送り、その端末で開いてください。.*参加コードを表示したままの画面にリンクを貼り付け/);
  assert.match(join, /親となる端末のカメラで元のQRコードを読み取るか、元の参加コードを親となる端末のアプリに貼り付け/);
  assert.doesNotMatch(readFileSync(path.join(built, "sitemap.xml"), "utf8"), /join/);
});

// "/" and "/screen-placement/" are built from site/ (43 locales); the other files are pages/ as they are.
const built = mkdtempSync(join(tmpdir(), "lb-pages-"));
execFileSync(process.execPath, [fileURLToPath(new URL("../../../site/build.mjs", import.meta.url)), built]);
after(() => rmSync(built, { recursive: true, force: true }));

test("the root pages and the 404 page are static: no program, no form, no request; they link to the guide and the repository", () => {
  for (const p of ["index.html", "de/index.html", "404.html"]) {
    const html = readFileSync(join(built, p), "utf8");
    assert.doesNotMatch(html, /<(?:script|form|input|svg|canvas|iframe)\b/i, p);
    assert.deepEqual(html.match(/<img\b[^>]*>/g), ['<img src="/assets/kitepon-dev-on-night.png" alt="kitepon.dev" width="93" height="28">'], p);
    assert.match(html, /content="default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'"/, p);
    // the only <link> that loads anything is the empty icon; canonical and alternate make no request
    assert.deepEqual(html.match(/<link\b(?![^>]*rel="(?:canonical|alternate)")[^>]*>/g), ['<link rel="icon" href="data:,">'], p);
    const body = html.slice(html.indexOf("<body>")).replace(/<details[\s\S]*<\/details>/, "");
    const guide = p === "de/index.html" ? "/de/screen-placement/" : "/screen-placement/";
    assert.deepEqual([...body.matchAll(/href="([^"]+)"/g)].map((m) => m[1]), ["https://kitepon.dev/", guide, "https://github.com/kitepon/login-billing"], p);
  }
});

test("the wordmark is a file of the site and the brand pages carry no off-brand Tailwind colour", () => {
  const site = (p: string) => readFileSync(join(built, p));
  assert.equal(site("assets/kitepon-dev-on-night.png").subarray(1, 4).toString(), "PNG");
  for (const p of ["index.html", "404.html", "join/index.html", "screen-placement/index.html"]) {
    const html = site(p).toString("utf8");
    assert.doesNotMatch(html, /#(?:0f172a|1d4ed8|2563eb|6d28d9|3730a3|0f766e|f6f7fb|f8fafc)\b/i, p);
    assert.doesNotMatch(html, /fonts\.googleapis|fonts\.gstatic|"Inter"/i, p);
  }
});
