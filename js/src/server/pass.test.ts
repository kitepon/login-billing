import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PassCodec, TicketCodec, newPassId, passIdBelongsTo } from "./pass.js";
import { seal, aesKey, utf8 } from "./crypto.js";
import { fromB64u } from "./crypto.js";
import { LoginBillingError } from "./errors.js";

const v = JSON.parse(readFileSync(new URL("../../../vectors/pass.json", import.meta.url), "utf8"));
const kv = JSON.parse(readFileSync(new URL("../../../vectors/k.json", import.meta.url), "utf8"));

test("pass seals to the fixed vector and opens back", async () => {
  const codec = new PassCodec({ current: { id: v.keyId, key: v.passKeyBase64url } });
  assert.equal(await codec.seal(v.body, fromB64u(v.ivBase64url)), v.pass);
  assert.deepEqual(await codec.open(v.pass), v.body);
});

test("rotation: a pass sealed with the previous key still opens; an unknown key does not", async () => {
  const old = new PassCodec({ current: { id: "k1", key: v.passKeyBase64url } });
  const token = await old.seal(v.body);
  const rotated = new PassCodec({ current: { id: "k2", key: new Uint8Array(32).fill(5) }, previous: { id: "k1", key: v.passKeyBase64url } });
  assert.deepEqual(await rotated.open(token), v.body);
  const fresh = new PassCodec({ current: { id: "k2", key: new Uint8Array(32).fill(5) } });
  await assert.rejects(fresh.open(token), (e: unknown) => e instanceof LoginBillingError && e.code === "pass_invalid");
});

test("tampered or malformed passes are pass_invalid", async () => {
  const codec = new PassCodec({ current: { id: v.keyId, key: v.passKeyBase64url } });
  const bad = v.pass.slice(0, -2) + (v.pass.endsWith("A") ? "BB" : "AA");
  for (const t of [bad, "v2." + v.pass.slice(3), "", "v1.k1", "v1.k1.@@@", v.pass + ".x"]) {
    await assert.rejects(codec.open(t), (e: unknown) => e instanceof LoginBillingError && e.code === "pass_invalid");
  }
});

test("pass id carries an HMAC tag over K (fixed vector)", async () => {
  const kKey = fromB64u(kv.kKeyBase64url);
  const p = v.passId;
  assert.equal(await newPassId(kKey, p.k, fromB64u(p.randomBase64url)), p.pid);
  assert.ok(await passIdBelongsTo(kKey, p.k, p.pid));
  assert.ok(!(await passIdBelongsTo(kKey, kv.cases[1].k, p.pid)));
  assert.ok(!(await passIdBelongsTo(kKey, p.k, "short")));
});

test("1.20: a signed pass seals to its vector and opens back; the old vector is unchanged", async () => {
  const codec = new PassCodec({ current: { id: v.keyId, key: v.passKeyBase64url } });
  assert.equal(await codec.seal(v.signed.body, fromB64u(v.ivBase64url)), v.signed.pass);
  assert.deepEqual(await codec.open(v.signed.pass), v.signed.body);
  assert.equal(await codec.seal(v.body, fromB64u(v.ivBase64url)), v.pass);
});

test("1.20: an unknown kind letter reads as handoff, never as a phone", async () => {
  const keys = { current: { id: v.keyId, key: v.passKeyBase64url } };
  const key = await aesKey(fromB64u(v.passKeyBase64url));
  const data = await seal(key, utf8(JSON.stringify({ ...v.sealedJson, d: "x" })), utf8("lb-pass-v1." + v.keyId));
  const token = "v1." + v.keyId + "." + Buffer.from(data).toString("base64url");
  assert.equal((await new PassCodec(keys).open(token)).kind, "handoff");
});

test("1.20: the ticket seals to its vector; a ticket never opens as a pass, a pass never as a ticket", async () => {
  const keys = { current: { id: v.keyId, key: v.passKeyBase64url } };
  const tickets = new TicketCodec(keys);
  const passes = new PassCodec(keys);
  assert.equal(await tickets.seal(v.ticket.body, fromB64u(v.ivBase64url)), v.ticket.ticket);
  assert.deepEqual(await tickets.open(v.ticket.ticket), v.ticket.body);
  await assert.rejects(passes.open(v.ticket.ticket), (e: unknown) => e instanceof LoginBillingError && e.code === "pass_invalid");
  // Even relabelled with the pass prefix, the AAD differs, so the ticket does not open as a pass.
  await assert.rejects(passes.open("v1" + v.ticket.ticket.slice(2)), (e: unknown) => e instanceof LoginBillingError && e.code === "pass_invalid");
  for (const p of [v.pass, v.signed.pass, "t1" + v.pass.slice(2)]) {
    await assert.rejects(tickets.open(p), (e: unknown) => e instanceof LoginBillingError && e.code === "ticket_invalid");
  }
});
