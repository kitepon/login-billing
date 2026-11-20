// Smoke worker: the server part bundled for workerd. MemoryStorage is fine here because the smoke test runs one isolate.
import { createLoginBilling, createHandler, MemoryStorage } from "../dist/server/index.js";

const lb = createLoginBilling({
  signIn: { apple: ["dev.example.app"] },
  products: [{ productId: "monthly", store: "apple", kind: "subscription" }],
  kKey: new Uint8Array(32).fill(7),
  passKeys: { current: { id: "k1", key: new Uint8Array(32).fill(9) } },
  billing: "off",
  storage: new MemoryStorage(),
});
const handler = createHandler(lb, { prefix: "/auth/v1", origins: ["https://app.example"] });

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/k") return Response.json({ k: await lb.deriveK("apple", url.searchParams.get("s") ?? "") });
    return (await handler.handle(request)) ?? new Response("not found", { status: 404 });
  },
};
