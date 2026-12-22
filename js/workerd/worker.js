// Smoke only, never deploy: the keyholes (1.47) as a product would run them under workerd, on the library's in-memory store.
import { createKeyholes, createTeams, keyWindow, MemoryKeyholeStore, MemoryTeamStore } from "../dist/server/index.js";

// ECDSA P-256 raw-point import and verify, SHA-256, and the routes. The product's prefix stays in the signed path.
let keyholes;
const keyholesFor = () => (keyholes ??= createKeyholes({ appId: "dev.example.app", origin: "https://x", store: new MemoryKeyholeStore() }));

let teams;
const teamsFor = () => {
  if (teams) return teams;
  const store = new MemoryTeamStore();
  const kh = createKeyholes({ appId: "dev.example.app", origin: "https://x", store });
  teams = createTeams({ appId: "dev.example.app", origin: "https://x", store, keyholes: kh, window: keyWindow({ keys: { k1: new Uint8Array(32).fill(7) }, current: "k1" }), audiences: { google: [], apple: [] }, rules: { inactiveDays: 400 } });
  return teams;
};

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/kh/")) return keyholesFor().handle({ method: request.method, path: url.pathname + url.search, headers: request.headers, body: new Uint8Array(await request.arrayBuffer()) });
    if (url.pathname.startsWith("/t/")) return teamsFor().handle({ method: request.method, path: url.pathname + url.search, url: request.url, headers: request.headers, body: new Uint8Array(await request.arrayBuffer()) });
    return new Response("not found", { status: 404 });
  },
};
