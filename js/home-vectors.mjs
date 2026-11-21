// Writes vectors/home/sequence.json: one real run of the home wire (home part + the server part as operator, the test kit's stores):
// a first binding, a later login, a reprove, and a stop from the phone ending the session at the next ticket check.
// Tokens, codes, nonces and tickets are random in every run; the paths, bodies' shapes, statuses, codes and the order are the contract.
import { writeFileSync } from "node:fs";
import { createLoginBilling, createHandler, MemoryStorage } from "./dist/server/index.js";
import { createTestKit } from "./dist/testing/index.js";
import { createHomePart, createHomeHandler } from "./dist/home/index.js";

let clock = Date.parse("2026-11-22T00:00:00Z");
const now = () => clock;
const kit = await createTestKit({ now });
const BUNDLE = "dev.example.app", HOME = "https://home.example:8443";
const lb = createLoginBilling({ signIn: { apple: [BUNDLE] }, stores: { apple: kit.appleStore(BUNDLE) }, products: [{ productId: "monthly", store: "apple", kind: "subscription" }], kKey: new Uint8Array(32).fill(7), passKeys: { current: { id: "k1", key: new Uint8Array(32).fill(9) } }, storage: new MemoryStorage(now), fetch: kit.fetch, now });
const op = createHandler(lb, { prefix: "/auth/v1" });
let doc;
const home = createHomePart({ operator: "https://op.example/auth/v1", store: { load: async () => doc && structuredClone(doc), save: async (s) => { doc = structuredClone(s); } }, fetch: async (u, i) => (await op.handle(new Request(u, i))) ?? new Response("", { status: 404 }), now });
const handle = createHomeHandler(home);
const steps = [];
async function call(note, req) {
  const res = await handle(req);
  steps.push({ note, request: { method: req.method, path: req.path, headers: req.headers, body: req.body ? JSON.parse(req.body) : undefined }, response: { status: res.status, body: JSON.parse(res.body), events: res.events } });
  return JSON.parse(res.body);
}
async function phone(sub, tx) {
  const k = await lb.deriveK("apple", sub);
  kit.apple.transactions[tx] = { transactionId: tx, originalTransactionId: tx, productId: "monthly", bundleId: BUNDLE, appAccountToken: k, type: "Auto-Renewable Subscription", expiresDate: clock + 30 * 86_400_000 };
  kit.apple.status[tx] = 1;
  const { nonce } = await lb.signInNonce();
  return lb.signIn({ provider: "apple", idToken: await kit.appleIdToken({ aud: BUNDLE, sub, nonce }), nonce, receipts: [{ store: "apple", transactionId: tx }] });
}
const p1 = await phone("owner", "9001");
await call("probe of an unbound server", { method: "GET", path: "session", headers: {} });
const { code: setup } = await home.setupCode();
let { nonce } = await call("first binding: nonce", { method: "POST", path: "login/nonce", headers: {}, body: "{}" });
let proof = (await lb.proveStart(p1.pass, { audience: HOME, nonce, ticketFor: "push-hash-1" })).code;
const first = await call("first binding: proof with the setup code (shown on the host)", { method: "POST", path: "login/prove", headers: {}, body: JSON.stringify({ code: proof, audience: HOME, nonce, kind: "android", setupCode: setup, ticketFor: "push-hash-1" }) });
const p2 = await phone("owner", "9002");
({ nonce } = await call("later login: nonce", { method: "POST", path: "login/nonce", headers: {}, body: "{}" }));
proof = (await lb.proveStart(p2.pass, { audience: HOME, nonce, ticketFor: "push-hash-2" })).code;
await call("later login of the owner's second app", { method: "POST", path: "login/prove", headers: {}, body: JSON.stringify({ code: proof, audience: HOME, nonce, kind: "windows", ticketFor: "push-hash-2" }) });
const stranger = await phone("someone-else", "9003");
({ nonce } = await call("a stranger: nonce", { method: "POST", path: "login/nonce", headers: {}, body: "{}" }));
proof = (await lb.proveStart(stranger.pass, { audience: HOME, nonce, ticketFor: "x" })).code;
await call("a stranger's proof is refused, nothing kept", { method: "POST", path: "login/prove", headers: {}, body: JSON.stringify({ code: proof, audience: HOME, nonce, kind: "android", ticketFor: "x" }) });
const bearer = { authorization: "Bearer " + first.token };
({ nonce } = await call("reprove: nonce", { method: "POST", path: "login/nonce", headers: {}, body: "{}" }));
proof = (await lb.proveStart(p1.pass, { audience: HOME, nonce, ticketFor: "push-hash-1" })).code;
await call("reprove of the first session", { method: "POST", path: "session/prove", headers: bearer, body: JSON.stringify({ code: proof, audience: HOME, nonce }) });
await call("the session's probe", { method: "GET", path: "session", headers: bearer });
clock += 11 * 60_000;
const { nonce: n2 } = await lb.signInNonce();
await lb.signIn({ provider: "apple", idToken: await kit.appleIdToken({ aud: BUNDLE, sub: "owner", nonce: n2 }), nonce: n2, stopOthers: true });
const swept = await home.sweep({ used: [first.sessionId] });
steps.push({ note: "the person stops all others from a new phone sign-in; the product's sweep (used: the first session) ends it at the next ticket check", sweep: { used: ["<first sessionId>"] }, events: swept.events });
await call("the stopped session's bearer is now unknown: 401, the app deletes its token", { method: "GET", path: "sessions", headers: bearer });
const text = JSON.stringify({ note: "One real run of the home wire v1 (docs/home-wire-v1.md). Tokens, codes, nonces, ids and tickets are random in every run; paths, body shapes, statuses, error codes and the order are what a client part must match.", steps }, null, 2) + "\n";
writeFileSync(new URL("../vectors/home/sequence.json", import.meta.url), text);
console.log("steps", steps.length);
