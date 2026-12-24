// CI gates of the 43-locale site (kitepon-43-locale §4.3). Run: node --test site/build.test.mjs
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { build, checkCatalog, PAGES, url } from "./build.mjs";
import { LOCALES } from "./locales.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const load = (id) => JSON.parse(readFileSync(join(here, "catalog", id + ".json"), "utf8"));
const ids = LOCALES.map((l) => l[0]);
const out = mkdtempSync(join(tmpdir(), "lb-site-"));
build(out);
after(() => rmSync(out, { recursive: true, force: true }));
const page = (id, path) => readFileSync(join(out, url(id, path), "index.html"), "utf8");

test("43 locales, one catalog each, one key tree", () => {
  assert.equal(new Set(ids).size, 43);
  assert.deepEqual(readdirSync(join(here, "catalog")).sort(), ids.map((id) => id + ".json").sort());
  const ja = load("ja");
  for (const id of ids) checkCatalog(id, load(id), ja);
});

test("a catalog with a missing key, a foreign tag or a changed token is refused", () => {
  const ja = { a: "x {store}" };
  for (const bad of [{}, { a: "<script>{store}" }, { a: "<b>{store}" }, { a: "x" }]) assert.throws(() => checkCatalog("xx", bad, ja));
});

test("no untranslated text is left", () => {
  // strings that are the same as English in that language, on purpose (names, codes, borrowed words)
  const same = JSON.parse(readFileSync(join(here, "same-as-en.json"), "utf8"));
  const en = load("en");
  const leaks = [];
  for (const id of ids.filter((i) => i !== "ja" && i !== "en")) {
    for (const [k, v] of Object.entries(load(id))) {
      if (v === en[k] && !same[id]?.includes(k)) leaks.push(`${id} ${k}: same as en`);
      const text = v.replaceAll("結", "");
      if (/[\u3040-\u30ff]/.test(text) || (!id.startsWith("zh") && /[\u4e00-\u9fff]/.test(text))) leaks.push(`${id} ${k}: Japanese`);
    }
  }
  assert.deepEqual(leaks, []);
  for (const [a, b] of [["es", "es-419"], ["fr", "fr-CA"], ["pt-BR", "pt-PT"], ["zh-Hans", "zh-Hant"]]) assert.notDeepEqual(load(a), load(b), a + " " + b);
});

test("strings the script puts into attributes are plain", () => {
  for (const id of ids)
    for (const k of ["childCodeLabel", "childCodePlaceholder", "pcLicenseLabel", "pcLicensePlaceholder", "pcChannelLabel"]) assert.doesNotMatch(load(id)["js." + k], /["<]/, id + " " + k);
});

test("every built page has its lang, canonical, alternates, switcher and no arrow in a link", () => {
  const sitemap = readFileSync(join(out, "sitemap.xml"), "utf8");
  assert.equal(sitemap.match(/<loc>/g).length, 86);
  for (const [id, , og] of LOCALES)
    for (const p of PAGES) {
      const html = page(id, p.path);
      const at = "https://login-billing.kitepon.dev" + url(id, p.path);
      assert.ok(html.includes(`<html lang="${id}" dir="ltr">`), at);
      assert.ok(html.includes(`<link rel="canonical" href="${at}">`), at);
      assert.ok(html.includes(`<meta property="og:locale" content="${og}">`), at);
      assert.equal(html.match(/<link rel="alternate" hreflang=/g).length, 44, at);
      assert.ok(html.includes(`hreflang="x-default" href="https://login-billing.kitepon.dev${p.path}"`), at);
      assert.ok(sitemap.includes(`<loc>${at}</loc>`), at);
      for (const [to] of LOCALES) assert.ok(html.includes(`<a href="${url(to, p.path)}" lang="${to}"`), at + " " + to);
      assert.doesNotMatch(html.replace(/<script>[\s\S]*<\/script>/g, ""), /\{\{|<a\b[^>]*>(?:(?!<\/a>)[\s\S])*[→←↗↓]/, at);
      for (const script of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) new vm.Script(script[1]);
    }
  assert.ok(page("de", "/").includes('href="/de/screen-placement/"'));
});

test("the files of pages/ arrive unchanged", () => {
  const src = join(here, "..", "pages");
  for (const name of readdirSync(src, { recursive: true })) {
    if (statSync(join(src, name)).isFile()) assert.deepEqual(readFileSync(join(out, name)), readFileSync(join(src, name)), name);
  }
});
