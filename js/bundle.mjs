// The home part and the guard as one ESM file each, with no imports but node: builtins (contract 1.21 section 9, R5): a product may ship
// them as two copies in two processes, with no node_modules. Output: bundle/login-billing-home.mjs, bundle/login-billing-home-guard.mjs.
import { build } from "esbuild";
import { readFileSync } from "node:fs";
const version = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")).version;
for (const [entry, out] of [["dist/home/index.js", "bundle/login-billing-home.mjs"], ["dist/home/guard.js", "bundle/login-billing-home-guard.mjs"]]) {
  await build({ entryPoints: [entry], bundle: true, format: "esm", platform: "node", target: "node22", outfile: out, banner: { js: "// @kitepon/login-billing " + version + " " + out.slice(7) }, legalComments: "none" });
}
console.log("bundled");
