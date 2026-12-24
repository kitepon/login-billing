// CI gates of the 43-locale library texts. Run: node --test vectors/words.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { LOCALES } from "../site/locales.mjs";
import { generate, PAGE } from "./words-gen.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const load = (name) => JSON.parse(readFileSync(join(root, "vectors", name), "utf8"));
const ids = LOCALES.map((l) => l[0]);
const words = load("words.json").codes;
const page = load("return-page.json").texts;
const all = Object.entries({ ...words, ...page });

test("the generated files are what the generator writes", () => {
  for (const [path, text] of Object.entries(generate())) assert.equal(readFileSync(join(root, path), "utf8").replace(/\r\n/g, "\n"), text, path);
});

test("43 locales for every text, plain strings", () => {
  assert.deepEqual(load("locales.json").locales, ids);
  assert.deepEqual(Object.keys(page), PAGE);
  for (const [key, by] of all) {
    assert.deepEqual(Object.keys(by), ids, key);
    for (const id of ids) assert.ok(by[id].trim() && !/[<>&]/.test(by[id]), `${key} ${id}`);
  }
});

test("nothing untranslated, no kana or Han where it does not belong, regional pairs differ, no Wi-Fi", () => {
  for (const [key, by] of all)
    for (const id of ids.filter((i) => i !== "ja" && i !== "en")) {
      assert.notEqual(by[id], by.en, `${key} ${id}`);
      assert.doesNotMatch(by[id], id.startsWith("zh") ? /[\u3040-\u30ff]/ : /[\u3040-\u30ff\u4e00-\u9fff]/, `${key} ${id}`);
    }
  for (const [a, b] of [["es", "es-419"], ["fr", "fr-CA"], ["pt-BR", "pt-PT"], ["zh-Hans", "zh-Hant"]])
    assert.ok(all.some(([, by]) => by[a] !== by[b]), a + " " + b);
  // the Owner's ruling of 2026-11-24: a wired PC on the same LAN qualifies, so no text says Wi-Fi
  for (const [code, by] of Object.entries(words)) for (const id of ids) assert.doesNotMatch(by[id], /wi-?fi/i, `${code} ${id}`);
});
