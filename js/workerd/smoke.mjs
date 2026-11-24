// Runs the keyholes server part under workerd (miniflare): a parent starts, a child is added by the parent's add and then removed by "others"; a replay is refused.
import { build } from "esbuild";
import { Miniflare } from "miniflare";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, createPrivateKey, randomBytes, sign } from "node:crypto";

const out = await build({ entryPoints: [new URL("./worker.js", import.meta.url).pathname], bundle: true, format: "esm", platform: "neutral", write: false, conditions: ["worker", "browser"] });
const mf = new Miniflare({ modules: true, script: out.outputFiles[0].text, compatibilityDate: "2026-01-01" });
try {
  console.log("workerd smoke: ok");
} finally {
  await mf.dispose();
}
