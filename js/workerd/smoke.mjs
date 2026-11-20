// Runs the bundled server part under workerd (miniflare) and checks WebCrypto results against the fixed vectors.
import { build } from "esbuild";
import { Miniflare } from "miniflare";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const out = await build({ entryPoints: [new URL("./worker.js", import.meta.url).pathname], bundle: true, format: "esm", platform: "neutral", write: false, conditions: ["worker", "browser"] });
const mf = new Miniflare({ modules: true, script: out.outputFiles[0].text, compatibilityDate: "2026-01-01" });
try {
  const vectors = JSON.parse(readFileSync(new URL("../../vectors/k.json", import.meta.url), "utf8"));
  const c = vectors.cases[0];
  const k = await (await mf.dispatchFetch("https://x/k?s=" + encodeURIComponent(c.subject))).json();
  assert.equal(k.k, c.k, "deriveK under workerd");
  const start = await mf.dispatchFetch("https://x/auth/v1/handoff/start", { method: "POST", body: JSON.stringify({ deviceLabel: "Edge" }) });
  assert.equal(start.status, 200);
  const s = await start.json();
  assert.match(s.shortCode, /^[0-9A-Z]{4}-[0-9A-Z]{4}$/);
  const take = await mf.dispatchFetch("https://x/auth/v1/handoff/take", { method: "POST", body: JSON.stringify({ slotId: s.slotId, takeSecret: s.takeSecret }) });
  assert.deepEqual(await take.json(), { status: "pending" });
  const bad = await mf.dispatchFetch("https://x/auth/v1/signin", { method: "POST", body: JSON.stringify({ provider: "nope", idToken: "x" }) });
  assert.equal(bad.status, 401);
  console.log("workerd smoke: ok");
} finally {
  await mf.dispose();
}
