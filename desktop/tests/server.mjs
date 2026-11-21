// A real server part for the desktop part's tests (desktop/build.sh): wire v1 at /auth/v1 on 127.0.0.1, the test kit's providers and stores,
// and test-only routes that play the person at the provider and the person's phone. Prints "PORT <n>" once listening.
import http from "node:http";
import { createLoginBilling, createHandler, MemoryStorage, deriveKWith } from "../../js/dist/server/index.js";
import { createTestKit } from "../../js/dist/testing/index.js";

const kit = await createTestKit();
const KKEY = new Uint8Array(32).fill(7);
const BUNDLE = "dev.example.app";
const exemptK = await deriveKWith(KKEY, "google", "exempt-person");
let lb, handler;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = Buffer.concat(chunks).toString();
  const send = (status, text, headers = {}) => { res.writeHead(status, headers); res.end(text); };
  try {
    if (url.pathname === "/test/provider") {
      // The person at the provider: answers the callback address the provider would send the browser to.
      return send(200, await kit.signInAtProvider(url.searchParams.get("url"), { sub: url.searchParams.get("sub"), cancel: url.searchParams.get("cancel") === "1" }));
    }
    if (url.pathname === "/test/phone") {
      // The person's paid iPhone: a native sign-in with a live subscription bought under that person's K.
      const { sub } = JSON.parse(body);
      const k = await lb.deriveK("apple", sub);
      // Apple transaction ids are digits; the server refuses anything else before asking the store.
      const tx = String(4000 + Object.keys(kit.apple.transactions).length);
      kit.apple.transactions[tx] = { transactionId: tx, originalTransactionId: tx, productId: "monthly", bundleId: BUNDLE, appAccountToken: k, type: "Auto-Renewable Subscription", expiresDate: Date.now() + 30 * 86_400_000 };
      kit.apple.status[tx] = 1;
      const { nonce } = await lb.signInNonce();
      const r = await lb.signIn({ provider: "apple", idToken: await kit.appleIdToken({ aud: BUNDLE, sub, nonce }), nonce, receipts: [{ store: "apple", transactionId: tx }] });
      return send(200, JSON.stringify({ pass: r.pass }));
    }
    if (url.pathname === "/test/approve") {
      const { pass, slotId } = JSON.parse(body);
      await lb.handoffApprove(pass, { slotId });
      await lb.handoffConfirm(pass, { slotId });
      return send(200, "{}");
    }
    if (url.pathname === "/test/redirect") return send(302, "", { location: "https://evil.example/" });
    if (url.pathname === "/api/me") {
      try {
        const a = await handler.authenticate(new Request("http://127.0.0.1" + req.url, { headers: req.headers }));
        return send(200, JSON.stringify({ kind: a.kind }), Object.fromEntries(a.headers));
      } catch (e) {
        return send(401, JSON.stringify({ error: e.code ?? "pass_invalid" }), { "content-type": "application/json" });
      }
    }
    const r = await handler.handle(new Request("http://127.0.0.1" + req.url, { method: req.method, headers: req.headers, body: req.method === "POST" ? body : undefined }));
    if (!r) return send(404, "");
    res.writeHead(r.status, Object.fromEntries(r.headers));
    res.end(Buffer.from(await r.arrayBuffer()));
  } catch (e) {
    send(500, String(e?.code ?? "internal"));
  }
});

server.listen(0, "127.0.0.1", () => {
  const port = server.address().port;
  lb = createLoginBilling({
    signIn: { apple: [BUNDLE] },
    stores: { apple: kit.appleStore(BUNDLE) },
    products: [{ productId: "monthly", store: "apple", kind: "subscription" }],
    kKey: KKEY,
    passKeys: { current: { id: "k1", key: new Uint8Array(32).fill(9) } },
    exemptK: [exemptK],
    storage: new MemoryStorage(),
    fetch: kit.fetch,
    log: () => {},
    webSignIn: { publicOrigin: "http://127.0.0.1:" + port, ...kit.webClients(), returns: { loopback: true } },
  });
  handler = createHandler(lb, { prefix: "/auth/v1" });
  console.log("PORT " + port);
});
