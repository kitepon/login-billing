#!/usr/bin/env node
// Writes the whole static site into <out>: pages/ byte for byte, the templates in every locale, sitemap.xml.
// Usage: node site/build.mjs <out>
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { LOCALES } from "./locales.mjs";

const ORIGIN = "https://login-billing.kitepon.dev";
const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (p) => readFileSync(join(root, p), "utf8");
export const PAGES = [
  { path: "/", template: "index.html", title: null, description: "i.intro" },
  { path: "/screen-placement/", template: "screen-placement.html", title: "s.title", description: "s.tagline" },
];

export const url = (id, path) => (id === "ja" ? "" : "/" + id) + path;
const escapeAttr = (s) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
const plain = (s) => s.replace(/<[^>]*>/g, "");

// A value may hold only these tags, balanced; its code spans and {tokens} must be the same as in ja.
const TAG = /<\/?(?:b|u|code)>|<br>|<span class="api">|<\/span>/g;
const fixed = (s) => [...(s.match(/<span class="api">[^<]*<\/span>|<code>[^<]*<\/code>/g) ?? []), ...(s.match(/\{[A-Za-z]+\}/g) ?? [])].sort().join("");
export function checkCatalog(id, catalog, ja) {
  const keys = Object.keys(ja);
  const missing = keys.filter((k) => !(k in catalog));
  const extra = Object.keys(catalog).filter((k) => !(k in ja));
  if (missing.length || extra.length) throw new Error(`${id}: missing ${missing} extra ${extra}`);
  for (const k of keys) {
    const v = catalog[k];
    if (typeof v !== "string" || !v.trim()) throw new Error(`${id}: ${k} is empty`);
    if (v.replace(TAG, "").includes("<")) throw new Error(`${id}: ${k} has a tag that is not allowed`);
    const open = [];
    for (const t of v.match(TAG) ?? []) {
      if (t === "<br>") continue;
      const name = t.match(/[a-z]+/)[0];
      if (t[1] !== "/") open.push(name);
      else if (open.pop() !== name) throw new Error(`${id}: ${k} has unbalanced tags`);
    }
    if (open.length) throw new Error(`${id}: ${k} has unbalanced tags`);
    if (fixed(v) !== fixed(ja[k])) throw new Error(`${id}: ${k} changes a code span or a {token}`);
  }
}

function switcher(id, path, label) {
  const name = LOCALES.find((l) => l[0] === id)[1];
  const links = LOCALES.map(([to, native]) => `<li><a href="${url(to, path)}" lang="${to}" hreflang="${to}"${to === id ? ' aria-current="page"' : ""}>${native}</a></li>`).join("");
  return `<style>
.lang-switch{margin:4px 0;font-size:14px;line-height:1.4;font-family:system-ui,sans-serif}
.lang-switch summary{display:inline-flex;align-items:center;gap:6px;min-height:44px;padding:0 14px;cursor:pointer;border:1px solid rgba(255,254,249,.4);border-radius:999px;color:#FFFEF9;font-weight:600}
.lang-switch ul{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,11em),1fr));gap:2px;margin:8px 0;padding:8px;list-style:none;background:#FFFEF9;border-radius:12px}
.lang-switch li{margin:0;min-width:0}
.lang-switch li a{display:flex;align-items:center;min-height:44px;padding:4px 10px;margin:0;color:#2149AA;font-size:14px;text-decoration:none;border-radius:8px;overflow-wrap:anywhere}
.lang-switch li a[aria-current]{background:#FBE5D2;color:#111B35;font-weight:700}
.lang-switch summary:focus-visible,.lang-switch li a:focus-visible{outline:3px solid #C65300;outline-offset:1px}
</style><details class="lang-switch"><summary><span>${escapeAttr(label)}:</span> <span>${name}</span></summary><nav aria-label="${escapeAttr(label)}"><ul>${links}</ul></nav></details>`;
}

function head(id, path, title, description) {
  const alternate = (lang, to) => `<link rel="alternate" hreflang="${lang}" href="${ORIGIN}${url(to, path)}">`;
  const meta = (kind, name, value) => `<meta ${kind}="${name}" content="${escapeAttr(value)}">`;
  return [
    meta("name", "description", description),
    `<link rel="canonical" href="${ORIGIN}${url(id, path)}">`,
    ...LOCALES.map(([l]) => alternate(l, l)),
    alternate("x-default", "ja"),
    meta("property", "og:type", "website"),
    meta("property", "og:title", title),
    meta("property", "og:description", description),
    meta("property", "og:url", ORIGIN + url(id, path)),
    meta("property", "og:locale", LOCALES.find((l) => l[0] === id)[2]),
  ].join("\n");
}

export function render(page, id, catalog) {
  const get = (k) => {
    if (!(k in catalog)) throw new Error(`${page.template}: no string ${k}`);
    return catalog[k];
  };
  const template = read("site/templates/" + page.template);
  const title = page.title ? get(page.title) : template.match(/<title>([^<{]+)<\/title>/)[1];
  const js = Object.fromEntries(Object.entries(catalog).filter(([k]) => k.startsWith("js.")).map(([k, v]) => [k.slice(3), v]));
  const special = {
    LANG: id,
    BASE: id === "ja" ? "" : "/" + id,
    HEAD: head(id, page.path, title, plain(get(page.description))),
    SWITCHER: switcher(id, page.path, get("i.lang")),
    JS_STRINGS: JSON.stringify(js).replace(/</g, "\\u003c"),
  };
  // one pass over the template, so a value is never read as a placeholder
  return template.replace(/\{\{(@?)([A-Za-z0-9_.-]+)\}\}/g, (_, attr, key) => (key in special ? special[key] : attr ? escapeAttr(get(key)) : get(key)));
}

// The join page is one page at /join/ with every locale in it: the link's path is the product's, and no script picks a language.
const JOIN = ["browser", "link", "qr"];
export function renderJoin(catalogs) {
  const sections = (c) => JOIN.map((s) => `<section>\n<h2>${c[`p.${s}.h`]}</h2>\n<p>${c[`p.${s}.body`]}</p>\n</section>\n`).join("");
  const open = ["ja", "en"].map((id) => `<div lang="${id}" dir="ltr">\n${sections(catalogs[id])}</div>`).join("\n<hr>\n");
  const others = LOCALES.filter(([id]) => id !== "ja" && id !== "en")
    .map(([id, name]) => `<details lang="${id}" dir="ltr"><summary>${name}</summary>\n${sections(catalogs[id])}</details>`).join("\n");
  const special = { TITLE: `${catalogs.ja["p.title"]} / ${catalogs.en["p.title"]}`, OPEN: open, OTHERS: others };
  return read("site/templates/join.html").replace(/\{\{([A-Z]+)\}\}/g, (_, key) => special[key]);
}

export function build(out) {
  if (existsSync(out) && readdirSync(out).length && !existsSync(join(out, "_redirects"))) throw new Error(`${out} is not empty and is not a built site`);
  const load = (id) => JSON.parse(read(`site/catalog/${id}.json`));
  const ja = load("ja");
  // every page is rendered before <out> is touched: a bad catalog writes nothing
  const files = [];
  const urls = [];
  const catalogs = {};
  for (const [id] of LOCALES) {
    const catalog = (catalogs[id] = load(id));
    checkCatalog(id, catalog, ja);
    for (const page of PAGES) {
      files.push([url(id, page.path) + "index.html", render(page, id, catalog)]);
      urls.push(ORIGIN + url(id, page.path));
    }
  }
  files.push(["/join/index.html", renderJoin(catalogs)]);
  files.push(["/sitemap.xml", `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.map((u) => `<url><loc>${u}</loc></url>\n`).join("")}</urlset>\n`]);
  rmSync(out, { recursive: true, force: true });
  cpSync(join(root, "pages"), out, { recursive: true });
  for (const [path, text] of files) {
    mkdirSync(dirname(join(out, path)), { recursive: true });
    writeFileSync(join(out, path), text);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (!process.argv[2]) {
    console.error("usage: node site/build.mjs <out>");
    process.exit(2);
  }
  build(resolve(process.argv[2]));
}
