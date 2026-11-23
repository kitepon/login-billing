// Example: a Node server that mounts the wire paths and protects one product route.
// Run: (cd js && npm run build) && node examples/server/server.mjs  -> http://localhost:8787
// Demo keys are random per start and billing is "off"; a real product reads its keys from its vault.
import { createServer } from "node:http";
import { randomBytes } from "node:crypto";
import { createLoginBilling, createHandler, MemoryStorage, LoginBillingError } from "../../js/dist/server/index.js";

const origin = process.env.ORIGIN ?? "http://localhost:8787";
// DEMO_PHONE=1: the server trusts a key it makes itself and prints a phone pass, so examples/device/approve.mjs can play the phone.
const demo = process.env.DEMO_PHONE === "1" ? await demoIdentity() : undefined;
const lb = createLoginBilling({
  ...(demo ? { fetch: demo.fetch } : {}),
  signIn: { apple: (process.env.APPLE_BUNDLE_IDS ?? "dev.example.app").split(","), google: (process.env.GOOGLE_CLIENT_IDS ?? "").split(",").filter(Boolean) },
  products: [{ productId: "monthly", store: "apple", kind: "subscription" }],
  kKey: randomBytes(32),
  passKeys: { current: { id: "demo", key: randomBytes(32) } },
  billing: "off",
  storage: new MemoryStorage(),
});
if (demo) {
  // Demo only, localhost only: printing a pass is never done outside this example.
  if (!/^http:\/\/(localhost|127\.0\.0\.1)(:|$)/.test(origin)) throw new Error("DEMO_PHONE needs a localhost ORIGIN");
  const { nonce } = await lb.signInNonce();
  console.log("demo phone pass: " + (await lb.signIn({ provider: "apple", idToken: await demo.token("dev.example.app", nonce), nonce, deviceLabel: "Demo phone" })).pass);
}

async function demoIdentity() {
  const { generateKeyPairSync, createSign } = await import("node:crypto");
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: "demo", alg: "RS256" };
  const b64 = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
  return {
    fetch: async (url, init) => String(url).startsWith("https://appleid.apple.com/auth/keys") ? Response.json({ keys: [jwk] }) : fetch(url, init),
    token: async (aud, nonce) => {
      const { createHash } = await import("node:crypto");
      const input = b64({ alg: "RS256", kid: "demo" }) + "." + b64({ iss: "https://appleid.apple.com", aud, sub: "demo-subject", exp: Math.floor(Date.now() / 1000) + 600, nonce: createHash("sha256").update(nonce).digest("hex") });
      return input + "." + createSign("RSA-SHA256").update(input).sign(privateKey).toString("base64url");
    },
  };
}

// 1.34: the cookie is __Host- and always Secure; browsers accept a Secure cookie on http://localhost, so the demo still works there.
const lbHttp = createHandler(lb, { prefix: "/auth/v1", origins: [origin] });

async function toRequest(req) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > 65_536) throw new Error("body too large");
    chunks.push(c);
  }
  const body = chunks.length ? Buffer.concat(chunks) : undefined;
  return new Request(new URL(req.url, origin), { method: req.method, headers: req.headers, body: req.method === "GET" || req.method === "HEAD" ? undefined : body });
}

async function send(res, response) {
  const headers = {};
  response.headers.forEach((v, k) => { headers[k] = k === "set-cookie" ? response.headers.getSetCookie() : v; });
  res.writeHead(response.status, headers);
  res.end(Buffer.from(await response.arrayBuffer()));
}

createServer((req, res) => serve(req, res).catch(() => { if (!res.headersSent) res.writeHead(500); res.end(); }))
  .listen(Number(new URL(origin).port || 8787), () => console.log("example server on " + origin));

async function serve(req, res) {
  const request = await toRequest(req);
  const handled = await lbHttp.handle(request);
  if (handled) return send(res, handled);
  const url = new URL(request.url);
  if (url.pathname === "/api/me") {
    // A product route: who is calling, and what may they use.
    try {
      const me = await lbHttp.authenticate(request);
      const headers = new Headers(me.headers);
      headers.set("content-type", "application/json");
      return send(res, new Response(JSON.stringify({ k: me.k, entitlements: me.entitlements }), { headers }));
    } catch (error) {
      return send(res, lbHttp.errorResponse(error instanceof LoginBillingError ? error.code : "internal", request));
    }
  }
  if (url.pathname === "/" || url.pathname === "/index.html") {
    const { readFile } = await import("node:fs/promises");
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    return res.end(await readFile(new URL("../web/index.html", import.meta.url)));
  }
  if (url.pathname === "/qrcode.mjs") {
    const { readFile } = await import("node:fs/promises");
    res.writeHead(200, { "content-type": "text/javascript" });
    return res.end(await readFile(new URL("../../js/node_modules/qrcode-generator/dist/qrcode.mjs", import.meta.url)));
  }
  if (url.pathname === "/web.js") {
    const { readFile } = await import("node:fs/promises");
    res.writeHead(200, { "content-type": "text/javascript" });
    return res.end(await readFile(new URL("../../js/dist/web/index.js", import.meta.url)));
  }
  res.writeHead(404).end();
}
