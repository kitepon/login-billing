// Tests only, never deploy: the real team server (createTeams on MemoryTeamStore, keyWindow, a test JWKS for the provider path) on a loopback port,
// launched by the Swift and Kotlin tests so that their TeamClients run against the real thing (r39b). Run `npm run build` in js/ first.
// Prints one JSON line {"port":N,"origin":"http://127.0.0.1:N","appId":...} when it listens; ends when stdin closes.
//   /p/team/*, /p/keys/*   the product's routes (createTeams.handle; the prefix /p is part of what the devices sign)
//   POST /test/token       { provider, sub, nonce } -> { token }  an RS256 identity token the server's check takes (the test's JWKS)
//   POST /test/legacy      { entry, key } stores a second parent like a 0.21.1 join
//   GET  /test/jwks       the testing provider's published keys
//   POST /test/clock       { advanceMs } -> { now }               the server's clock moves (the tests move their clients' clocks the same)
//   POST /p/own            a product's own route: teams.verify -> { team, entry, role, key, writableUntil, writable }, or the refusal (time_off carries the server's now)
//   GET  /test/now         -> { now }
//   POST /test/seal        { team, context, plain } (b64u) -> { record }     the server seals with the team's current data key
//   POST /test/open        { team, context, record } -> { plain }            the server opens
//   POST /test/migrate     { team, names: [[name, role]], days } -> { members: [{ name, member }] }   (12.9: teams.migrate)
//   POST /test/ticket      { team, name } -> { ticket }                                             (12.9: teams.claimTicket)
//   POST /test/sweep       -> { rotated, executed, dropped, deleted }
//   GET  /test/count?prefix=  -> { n }  the records the store holds under a prefix (what a deleted team must leave empty)
import http from "node:http";
import https from "node:https";
import { readFileSync } from "node:fs";
import { createSign, generateKeyPairSync } from "node:crypto";
import { createKeyholes, createTeams, keyWindow, MemoryTeamStore } from "../dist/server/index.js";

const APP = process.env.LB_APP_ID ?? "dev.example.app";
const b64u = (b) => Buffer.from(b).toString("base64url");
const clock = { offset: 0 };
const now = () => Date.now() + clock.offset;

const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = rsa.publicKey.export({ format: "jwk" });
const jwks = () => new Response(JSON.stringify({ keys: [{ kid: "e2e", kty: "RSA", n: jwk.n, e: jwk.e }] }), { status: 200 });
const token = ({ provider, sub, nonce }) => {
  const head = b64u(JSON.stringify({ alg: "RS256", kid: "e2e" }));
  const iat = Math.floor(now() / 1000) - 5;
  const body = b64u(JSON.stringify({
    iss: provider === "apple" ? "https://appleid.apple.com" : "https://accounts.google.com",
    aud: provider === "apple" ? "a-aud" : "g-aud", sub, iat, exp: iat + 3000, nonce,
  }));
  return head + "." + body + "." + b64u(createSign("RSA-SHA256").update(head + "." + body).sign(rsa.privateKey));
};

const store = new MemoryTeamStore(now);
let teams;
const handler = async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = Buffer.concat(chunks);
  const send = (status, value, headers = {}) => { res.writeHead(status, { "content-type": "application/json", ...headers }); res.end(JSON.stringify(value)); };
  const url = new URL(req.url, "http://x");
  try {
    if (url.pathname === "/p/own") { // a product's own route, checked by teams.verify (0.27.2)
      try {
        const v = await teams.verify({ method: req.method, path: url.pathname + url.search, headers: new Headers(req.headers), body: new Uint8Array(body) });
        return send(200, v);
      } catch (e) { return send(e.status ?? 500, e.body ? e.body() : { error: String(e?.code ?? "internal") }); }
    }
    if (url.pathname.startsWith("/p/")) {
      if (gateway && (!req.socket.encrypted || req.headers.cookie !== "lb_session=fixture")) return send(401, { error: "session_required" });
      const r = await teams.handle({ method: req.method, path: url.pathname + url.search, headers: new Headers(req.headers), body: new Uint8Array(body) });
      res.writeHead(r.status, Object.fromEntries(r.headers));
      return res.end(Buffer.from(await r.arrayBuffer()));
    }
    const json = body.length ? JSON.parse(body.toString("utf8")) : {};
    switch (url.pathname) {
      case "/test/token": return send(200, { token: token(json) });
      case "/test/legacy": {
        if (!(await store.keys(json.entry)).some(h => h.role === "parent") || await store.keyhole(json.key)) return send(400, { error: "bad_test_fixture" });
        await store.write({ set: [[json.key, { entry: json.entry, role: "parent" }]], delete: [] });
        return send(200, {});
      }
      case "/test/jwks": return send(200, await jwks().json());
      case "/test/clock": clock.offset += json.advanceMs; return send(200, { now: now() });
      case "/test/now": return send(200, { now: now() });
      case "/test/seal": return send(200, { record: b64u(await teams.seal(json.team, json.context, Buffer.from(json.plain, "base64url"))) });
      case "/test/open": return send(200, { plain: b64u(await teams.open(json.team, json.context, Buffer.from(json.record, "base64url"))) });
      case "/test/migrate": { // 12.9: the converter's call: { team, names: [[name, role]], days } -> { members: [{ name, member }] }
        const members = await Promise.all(json.names.map(async ([n, role]) => ({ nameHash: await teams.nameHash(json.team, n), role })));
        const r = await teams.migrate({ team: json.team, members, writableUntil: now() + json.days * 86_400_000 });
        return send(200, { members: r.members.map((m, i) => ({ name: json.names[i][0], member: m.member })) });
      }
      case "/test/ticket": return send(200, { ticket: await teams.claimTicket(json.team, await teams.nameHash(json.team, json.name)) });
      case "/test/sweep": return send(200, await teams.sweep());
      case "/test/count": return send(200, { n: store.records(url.searchParams.get("prefix") ?? "").length });
      default: return send(404, { error: "not_found" });
    }
  } catch (e) {
    return send(500, { error: String(e?.code ?? "internal") });
  }
};
let authorizationRequests = 0;
const gateway = process.env.LB_TEST_HTTPS_CERT ? https.createServer({
  cert: readFileSync(process.env.LB_TEST_HTTPS_CERT),
  key: readFileSync(process.env.LB_TEST_HTTPS_KEY),
}, (req, res) => {
  if (req.url === "/p/test-authorization-count") {
    return res.end(String(authorizationRequests));
  }
  if (req.url === "/p/test-authorization") {
    authorizationRequests++;
    if (req.headers.authorization === "Bearer authorization-fixture") return res.end("{}");
    res.writeHead(401, { "content-type": "application/json" });
    return res.end('{"error":"session_required"}');
  }
  if (req.url === "/p/redirect") {
    res.writeHead(307, { location: "/p/must-not-follow" });
    return res.end();
  }
  if (req.url === "/p/must-not-follow") {
    res.writeHead(500);
    return res.end();
  }
  return handler(req, res);
}) : undefined;
const server = http.createServer(handler);
const shutdown = () => server.close(() => gateway ? gateway.close(() => process.exit(0)) : process.exit(0));

server.listen(0, "127.0.0.1", async () => {
  if (gateway) await new Promise((resolve) => gateway.listen(0, "127.0.0.1", resolve));
  const port = server.address().port, origin = `http://127.0.0.1:${port}`;
  const keyholeOrigin = gateway ? `https://localhost:${gateway.address().port}` : origin;
  const keyholes = createKeyholes({ appId: APP, origin: keyholeOrigin, store, now });
  teams = createTeams({
    appId: APP, origin: keyholeOrigin, store, keyholes, window: keyWindow({ keys: { e2e: new Uint8Array(32).fill(9) }, current: "e2e" }),
    audiences: { google: ["g-aud"], apple: ["a-aud"] }, rules: { inactiveDays: 400, inviteNeedsPaid: true },
    now, fetch: async () => jwks(), // the provider's published keys: the test's own
  });
  console.log(JSON.stringify({ port, origin, keyholeOrigin, appId: APP }));
});
process.stdin.on("end", shutdown);
process.stdin.resume();
