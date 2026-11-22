import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { createLoginBilling, createHandler, MemoryStorage } from "./index.js";
import { fakeFetch, idToken, json, rsaKeys, SUB, EMAIL, NAME } from "../testing/fixtures.js";
import { hex, sha256, utf8 } from "./crypto.js";

test("no person data in logs, errors or answers", async () => {
  const rsa = await rsaKeys();
  const f = fakeFetch([(u) => (u.host.includes("apple") || u.host.includes("googleapis")) ? json({ keys: [{ ...rsa.jwk, kid: "kid1" }] }) : undefined]);
  const lb = createLoginBilling({ signIn: { apple: ["b"], google: ["g"] }, products: [], kKey: new Uint8Array(32).fill(1), passKeys: { current: { id: "k1", key: new Uint8Array(32).fill(2) } }, storage: new MemoryStorage(), fetch: f.fetch });
  const h = createHandler(lb, { prefix: "/v1", origins: [] });
  const seen: string[] = [];
  const saved = { ...console };
  for (const m of ["log", "info", "warn", "error", "debug", "trace"] as const) console[m] = (...a: unknown[]) => { seen.push(a.map(String).join(" ")); };
  try {
    const exp = Math.floor(Date.now() / 1000) + 600;
    const bodies: string[] = [];
    const call = async (body: unknown) => { const r = await h.handle(new Request("https://x/v1/signin", { method: "POST", body: JSON.stringify(body) })); bodies.push(await r!.text()); };
    const nonce = async () => ((await (await h.handle(new Request("https://x/v1/signin/nonce", { method: "POST", body: "{}" })))!.json()) as { nonce: string }).nonce;
    const n1 = await nonce();
    await call({ provider: "google", idToken: await idToken(rsa.pair.privateKey, { iss: "https://accounts.google.com", aud: "g.apps.googleusercontent.com", sub: SUB, exp, email: EMAIL, name: NAME, nonce: n1 }), nonce: n1 });
    const n2 = await nonce();
    await call({ provider: "apple", idToken: await idToken(rsa.pair.privateKey, { iss: "https://appleid.apple.com", aud: "b", sub: SUB, exp, email: EMAIL, nonce: hex(await sha256(utf8(n2))) }), nonce: n2 });
    await call({ provider: "google", idToken: await idToken(rsa.pair.privateKey, { iss: "https://accounts.google.com", aud: "wrong", sub: SUB, exp, email: EMAIL }) });
    await call({ provider: "google", idToken: "x." + btoa(EMAIL) + ".y" });
    assert.ok(bodies[0]!.includes('"k"') && bodies[1]!.includes('"k"'), "both sign-ins succeed (incl. hashed nonce)");
    const all = seen.join("\n") + bodies.join("\n");
    for (const secret of [SUB, EMAIL, NAME, "someone.private"]) assert.ok(!all.includes(secret), "leaked: " + secret);
  } finally {
    Object.assign(console, saved);
  }
});

test("the server part has no console calls but the one log line of log.ts (1.21)", () => {
  const dir = new URL("./", import.meta.url);
  const walk = (d: URL): string[] => readdirSync(d, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? walk(new URL(e.name + "/", d)) : e.name.endsWith(".js") && !e.name.endsWith(".test.js") ? [new URL(e.name, d).pathname] : []);
  for (const file of walk(dir)) {
    const n = (readFileSync(file, "utf8").match(/\bconsole\./g) ?? []).length;
    assert.equal(n, file.endsWith("/log.js") ? 1 : 0, file);
  }
});
