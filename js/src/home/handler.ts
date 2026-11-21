import { HOME_STATUS, HomeError, type HomeEvent, type HomePart } from "./home.js";

export type HomeRequest = { method: string; path: string; headers: Record<string, string | undefined>; body?: string; peer?: string };
export type HomeResponse = { status: number; headers: Record<string, string>; body: string; events: HomeEvent[] };

const MAX_BODY = 16 * 1024;

/**
 * The home wire v1 (docs/home-wire-v1.md) as a pure function (R4): the product gives method, path (below its prefix), headers, body and
 * the network peer; nothing of a socket, request or process is taken. "Cannot judge" is 503, never 401.
 */
export function createHomeHandler(part: HomePart) {
  const json = (status: number, body: unknown, events: HomeEvent[] = []): HomeResponse =>
    ({ status, headers: { "content-type": "application/json", "cache-control": "no-store" }, body: JSON.stringify(body), events });

  function parse(body: string | undefined): Record<string, unknown> {
    if (!body) return {};
    if (body.length > MAX_BODY) throw new HomeError("LOGIN_INPUT_INVALID");
    let v: unknown;
    try { v = JSON.parse(body); } catch { throw new HomeError("LOGIN_INPUT_INVALID"); }
    if (!v || typeof v !== "object" || Array.isArray(v)) throw new HomeError("LOGIN_INPUT_INVALID");
    return v as Record<string, unknown>;
  }

  async function route(r: HomeRequest): Promise<HomeResponse> {
    const path = r.path.replace(/^\/+|\/+$/g, "");
    const peer = r.peer ?? "";
    const m = r.method.toUpperCase();
    if (m === "GET" && path === "session") {
      const st = await part.status();
      const s = await part.sessionOf(r.headers);
      return json(200, { ...st, ...(s ? { session: { id: s.id, kind: s.kind, state: s.state, entitlements: s.ents } } : {}) });
    }
    // 1.0.2 (F3): a nonce asked with a valid session is not counted against the peer cap.
    if (m === "POST" && path === "login/nonce") return json(200, await part.nonce(peer, !(await part.sessionOf(r.headers))));
    if (m === "POST" && path === "login/prove") {
      const caller = await part.sessionOf(r.headers);
      const { events, ...out } = await part.prove(parse(r.body), peer, caller?.kind === "console");
      return json(200, out, events);
    }
    if (m === "POST" && path === "login/console") {
      const { events, ...out } = await part.consoleLogin(parse(r.body).code, peer);
      return json(200, out, events);
    }
    const s = await part.sessionOf(r.headers);
    if (!s) throw new HomeError("UNAUTHORIZED");
    if (m === "POST" && path === "session/prove") {
      if (s.kind !== "account") throw new HomeError("FORBIDDEN");
      const { events, ...out } = await part.reprove(s.id, parse(r.body));
      return json(200, out, events);
    }
    if (m === "GET" && path === "sessions") return json(200, { sessions: (await part.sessions()).map((x) => ({ ...x, current: x.id === s.id })) });
    if (m === "DELETE" && path.startsWith("sessions/")) return json(200, { ok: true }, await part.endSession(decodeURIComponent(path.slice(9))));
    if (path === "addresses") {
      if (m === "GET") return json(200, { addresses: await part.addresses() });
      const b = parse(r.body);
      if (m === "POST") {
        // An owner's app may add the address it is connected through (its session already is the owner); the console any address.
        const address = typeof b.address === "string" ? b.address : undefined;
        if (s.kind !== "console" && address === undefined) throw new HomeError("LOGIN_INPUT_INVALID");
        return json(200, { addresses: await part.addAddress(address as string) });
      }
      if (m === "DELETE") {
        // 1.0.2: a valid session asking for what it may not do keeps its token (403, never 401).
        if (s.kind !== "console") throw new HomeError("FORBIDDEN");
        return json(200, { addresses: await part.removeAddress(String(b.address)) });
      }
    }
    return json(404, { error: "SESSION_NOT_FOUND" });
  }

  return async function handle(r: HomeRequest): Promise<HomeResponse> {
    try {
      return await route(r);
    } catch (e) {
      const code = e instanceof HomeError ? e.code : "SESSION_STORE_UNAVAILABLE";
      return json(HOME_STATUS[code], { error: code }, e instanceof HomeError ? e.events : []);
    }
  };
}
