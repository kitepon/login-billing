// Smoke only, never deploy: the keyholes (1.47) as a product would run them under workerd, on the library's in-memory store.
import { createKeyholes, MemoryKeyholeStore } from "../dist/server/index.js";

// ECDSA P-256 raw-point import and verify, SHA-256, and the routes. The product's prefix stays in the signed path.
let keyholes;
const keyholesFor = () => (keyholes ??= createKeyholes({ appId: "dev.example.app", origin: "https://x", store: new MemoryKeyholeStore() }));

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/kh/")) return keyholesFor().handle({ method: request.method, path: url.pathname + url.search, headers: request.headers, body: new Uint8Array(await request.arrayBuffer()) });
    return new Response("not found", { status: 404 });
  },
};
