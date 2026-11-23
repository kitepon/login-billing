// The home part (contract 1.21 section 9, selfhosted-form.md 1.0): runs inside a user's own home server. It decides who may connect
// (the owner's account, proven by the app's own sign-in at the operator) and what that account is entitled to. It holds no pass and
// no secret of the operator, keeps no timer, writes no output, and never takes its own address from a request.
import { b64u, constantTimeEqual, fromB64u, hex, hmacSha256, randomBytes, sha256, utf8 } from "../server/crypto.js";

export type HomeCode =
  | "LOGIN_INPUT_INVALID" | "NONCE_INVALID" | "UNAUTHORIZED" | "AUDIENCE_UNKNOWN" | "SETUP_CODE_REQUIRED" | "LOGIN_CODE_INVALID"
  | "PROOF_REFUSED" | "NOT_OWNER_ACCOUNT" | "FORBIDDEN" | "SESSION_NOT_FOUND" | "LOGIN_RATE_LIMITED" | "LOGIN_OPERATOR_UNREACHABLE" | "SESSION_STORE_UNAVAILABLE";

export const HOME_STATUS: Record<HomeCode, number> = {
  LOGIN_INPUT_INVALID: 400, NONCE_INVALID: 400, UNAUTHORIZED: 401, AUDIENCE_UNKNOWN: 403, SETUP_CODE_REQUIRED: 403, LOGIN_CODE_INVALID: 403,
  PROOF_REFUSED: 403, NOT_OWNER_ACCOUNT: 403, FORBIDDEN: 403, SESSION_NOT_FOUND: 404, LOGIN_RATE_LIMITED: 429, LOGIN_OPERATOR_UNREACHABLE: 503, SESSION_STORE_UNAVAILABLE: 503,
};

/** The message is the code: nothing of a request, a token or an account goes into it. events: what the product must still deliver (setup.needed). */
export class HomeError extends Error {
  constructor(readonly code: HomeCode, readonly events: HomeEvent[] = []) { super(code); this.name = "HomeError"; }
}
const fail = (code: HomeCode): never => { throw new HomeError(code); };

export type HomeEntitlement = { productId: string; kind: string; store: string; expiresAt?: string };
export type EntitlementState = "active" | "none" | "unknown";

/** th: SHA-256 hex of the token. k, pid: the account and its login (never logged). tv: the ticket's value (the app's ticketFor). */
export type HomeSession = {
  id: string; th: string; kind: "account" | "console"; appKind: string; k?: string; pid?: string;
  state: EntitlementState; ents: HomeEntitlement[]; ticket?: string; tv?: string;
  created: number; lastProof: number; lastCheck: number; lastUse: number;
};

/** The one durable document: saved whole, atomically, private to the server's own user (the product's storage). */
export type HomeState = {
  v: 1; owner: { k: string } | { console: true } | null; enforced: boolean; addresses: string[]; nonceSecret: string; setV: number; sessions: HomeSession[];
};

export interface HomeStore {
  load(): Promise<HomeState | undefined>;
  save(state: HomeState): Promise<void>;
}

export type HomeEvent =
  | { type: "session.created"; sessionId: string }
  | { type: "session.ended"; sessionId: string }
  | { type: "entitlement.changed"; sessionId: string; state: EntitlementState }
  // 1.0.2 (F4): the setup code was spent and no binding followed; the product calls setupCode and shows the new one.
  | { type: "setup.needed" };

export type HomeConfig = {
  /** The operator's wire base, e.g. "https://app.example/auth/v1". */
  operator: string;
  store: HomeStore;
  fetch?: typeof fetch;
  now?: () => number;
  /** How long the last entitlement is kept when the operator cannot be reached; "no limit" keeps it until an answer comes. */
  cannotJudgeMs?: number | "no limit";
  /** Requests per peer and minute: nonce, prove (counted only when the operator would be asked), console (every try). */
  limits?: Partial<Record<"nonce" | "prove" | "console", number>>;
  /** The product's app kinds; a proof naming another kind is refused. Absent: any short name. */
  kinds?: string[];
};

const NONCE_MS = 120_000;
const SETUP_MS = 10 * 60_000;
const CHECK_MS = 10 * 60_000;
const IDLE_MS = 14 * 86_400_000;
const ID22 = /^[A-Za-z0-9_-]{22}$/;

/** scheme://host[:port], lowercase host, default port dropped, no path (contract 1.20). */
function exactOrigin(a: unknown): a is string {
  if (typeof a !== "string" || a.length > 512) return false;
  try {
    const u = new URL(a);
    return (u.protocol === "https:" || u.protocol === "http:") && u.origin === a;
  } catch { return false; }
}

const stateOf = (ents: HomeEntitlement[]): EntitlementState => (ents.length ? "active" : "none");
const cleanEnts = (v: unknown): HomeEntitlement[] =>
  Array.isArray(v) ? v.filter((e) => e && typeof e.productId === "string").map((e) => ({ productId: e.productId, kind: String(e.kind), store: String(e.store), ...(typeof e.expiresAt === "string" ? { expiresAt: e.expiresAt } : {}) })) : [];

export function createHomePart(config: HomeConfig) {
  const now = config.now ?? Date.now;
  const rawFetch = config.fetch ?? ((...a: Parameters<typeof fetch>) => fetch(...a));
  const operator = config.operator.replace(/\/+$/, "");
  const limits = { nonce: 30, prove: 10, console: 10, ...config.limits };
  let state: HomeState | undefined;
  let setup: { hash: string; until: number } | undefined;
  const consoleCodes = new Map<string, number>(); // hash -> until
  const counters = new Map<string, { n: number; until: number }>();
  let line: Promise<unknown> = Promise.resolve();

  /** The durable document, read once and kept; a failed read answers unavailable now and is tried again at the next call. */
  async function current(): Promise<HomeState> {
    if (state) return state;
    let loaded: HomeState | undefined;
    try { loaded = await config.store.load(); } catch { return fail("SESSION_STORE_UNAVAILABLE"); }
    if (loaded) { state = loaded; return state; }
    const fresh: HomeState = { v: 1, owner: null, enforced: false, addresses: [], nonceSecret: b64u(randomBytes(32)), setV: 1, sessions: [] };
    try { await config.store.save(fresh); } catch { return fail("SESSION_STORE_UNAVAILABLE"); }
    state = fresh;
    return state;
  }

  /** Changes are made on a copy, saved whole, then taken; one at a time. A failed save changes nothing and forgets the cache. */
  function mutate<T>(change: (s: HomeState) => T): Promise<T> {
    const run = line.then(async () => {
      const next = structuredClone(await current());
      const out = change(next);
      next.setV++;
      try { await config.store.save(next); } catch { state = undefined; return fail("SESSION_STORE_UNAVAILABLE"); }
      state = next;
      return out;
    });
    line = run.catch(() => undefined);
    return run;
  }

  function cap(kind: "nonce" | "prove" | "console", peer: string) {
    const key = kind + ":" + peer;
    const c = counters.get(key);
    const t = now();
    if (!c || c.until <= t) { counters.set(key, { n: 1, until: t + 60_000 }); if (counters.size > 10_000) counters.delete(counters.keys().next().value!); return; }
    if (++c.n > limits[kind]) fail("LOGIN_RATE_LIMITED");
  }

  const hashHex = async (s: string) => hex(await sha256(utf8(s)));
  const sameHex = (a: string, b: string) => a.length === b.length && constantTimeEqual(utf8(a), utf8(b));

  // ---- nonce: stateless (time.random.mac), 120 s ----
  async function nonceMac(secret: string, body: string) { return b64u((await hmacSha256(fromB64u(secret), utf8("home-nonce:" + body))).slice(0, 16)); }

  /** counted false: asked with a valid session, never held back by the stranger cap (1.0.2, F3). */
  async function nonce(peer = "", counted = true) {
    const s = await current();
    if (counted) cap("nonce", peer);
    const body = now().toString(36) + "." + b64u(randomBytes(12));
    return { nonce: body + "." + (await nonceMac(s.nonceSecret, body)) };
  }

  async function nonceOk(n: unknown): Promise<boolean> {
    if (typeof n !== "string" || n.length > 128) return false;
    const parts = n.split(".");
    if (parts.length !== 3) return false;
    const t = parseInt(parts[0]!, 36);
    if (!Number.isFinite(t) || now() - t > NONCE_MS || t > now() + 5_000) return false;
    return sameHex(await nonceMac((await current()).nonceSecret, parts[0] + "." + parts[1]), parts[2]!);
  }

  // ---- the operator: anonymous prove/take and ticket/check only, never following a redirect ----
  async function operatorCall(path: string, body: unknown): Promise<{ status: number; json: Record<string, unknown> }> {
    let res: Response;
    try {
      res = await rawFetch(operator + "/" + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), redirect: "manual", signal: AbortSignal.timeout(15_000) });
    } catch { return fail("LOGIN_OPERATOR_UNREACHABLE"); }
    if ((res.status >= 300 && res.status < 400) || res.type === "opaqueredirect" || res.status >= 500 || res.status === 429) return fail("LOGIN_OPERATOR_UNREACHABLE");
    const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    return { status: res.status, json };
  }

  async function proveTake(code: string, audience: string, n: string) {
    const r = await operatorCall("prove/take", { code, audience, nonce: n });
    if (r.status !== 200) return fail("PROOF_REFUSED");
    const { k, passId, ticket } = r.json;
    // Every account session carries a ticket: the home calls of the client parts always ask one.
    if (typeof k !== "string" || typeof passId !== "string" || typeof ticket !== "string") return fail("PROOF_REFUSED");
    return { k, passId, ticket, ents: cleanEnts(r.json.entitlements) };
  }

  function validProof(input: { code?: unknown; audience?: unknown; nonce?: unknown }) {
    if (typeof input?.code !== "string" || !ID22.test(input.code)) fail("LOGIN_INPUT_INVALID");
    if (!exactOrigin(input.audience)) fail("LOGIN_INPUT_INVALID");
  }

  async function newSession(kind: "account" | "console", appKind: string, p?: { k: string; passId: string; ticket: string; ents: HomeEntitlement[] }, tv?: string) {
    const token = b64u(randomBytes(32));
    const t = now();
    const s: HomeSession = {
      id: b64u(randomBytes(16)), th: await hashHex(token), kind, appKind, state: p ? stateOf(p.ents) : "none", ents: p?.ents ?? [],
      ...(p ? { k: p.k, pid: p.passId, ticket: p.ticket } : {}), ...(tv !== undefined ? { tv } : {}),
      created: t, lastProof: t, lastCheck: t, lastUse: t,
    };
    return { token, s };
  }

  /** Section 5. viaConsole: a console session binding an account on a server whose owner is "console". */
  async function prove(input: { code?: unknown; audience?: unknown; nonce?: unknown; kind?: unknown; setupCode?: unknown; ticketFor?: unknown }, peer = "", viaConsole = false) {
    const s0 = await current();
    validProof(input);
    if (typeof input.kind !== "string" || !/^[A-Za-z0-9_.-]{1,32}$/.test(input.kind) || (config.kinds && !config.kinds.includes(input.kind))) fail("LOGIN_INPUT_INVALID");
    if (!(await nonceOk(input.nonce))) fail("NONCE_INVALID");
    const audience = input.audience as string;
    const binding = s0.owner === null || (viaConsole && "console" in (s0.owner ?? {}));
    let register = false;
    let spent = false;
    if (s0.owner === null) {
      if (typeof input.setupCode !== "string" || !input.setupCode) fail("SETUP_CODE_REQUIRED");
      const h = await hashHex(input.setupCode as string);
      // From here to the spend nothing awaits: of two proofs with the right code exactly one takes it. A wrong code spends nothing.
      const shown = setup;
      if (!shown || shown.until <= now() || !sameHex(h, shown.hash)) fail("LOGIN_CODE_INVALID");
      register = !s0.addresses.includes(audience);
      cap("prove", peer);
      // 1.0.2 (F4): spent before the operator is asked; on plain http a listener may have seen it.
      setup = undefined;
      spent = true;
    } else if (!s0.addresses.includes(audience)) {
      fail("AUDIENCE_UNKNOWN");
    } else {
      cap("prove", peer);
    }
    let made: Awaited<ReturnType<typeof newSession>>;
    try {
      // R3: the setup code shows the person stands at the server; the address is the one that person's app reached it by.
      if (register) await mutate((s) => { if (!s.addresses.includes(audience)) s.addresses.push(audience); });
      const p = await proveTake(input.code as string, audience, input.nonce as string);
      const owner = (await current()).owner;
      if (!binding && !(owner && "k" in owner && owner.k === p.k)) fail("NOT_OWNER_ACCOUNT");
      // ticketFor: the value the app gave the operator for its ticket (sealed, unreadable here), so the push sender can find the session by it.
      made = await newSession("account", input.kind as string, p, typeof input.ticketFor === "string" && utf8(input.ticketFor).length <= 64 ? input.ticketFor : undefined);
      await mutate((st) => {
        if (binding) {
          // The owner is written only while the server is in the owner state the proof was read under (1.34, SEC-100): none only if it was
          // read none, console-owned only if it was read console-owned; another proof that bound it, or a reset, ends this one.
          const still = s0.owner === null ? st.owner === null : viaConsole && "console" in s0.owner && st.owner !== null && "console" in st.owner;
          if (!still) fail("NOT_OWNER_ACCOUNT");
          st.owner = { k: p.k }; st.enforced = true;
        } else if (!(st.owner && "k" in st.owner && st.owner.k === p.k)) {
          // 1.34 (N04): written only while the owner it was proved for is still the owner, in this same write (a reset may have run).
          fail("NOT_OWNER_ACCOUNT");
        }
        st.sessions.push(made.s);
      });
    } catch (e) {
      // A spent code with no binding must not strand the server: the product shows a new one.
      if (spent && (!state || state.owner === null)) throw new HomeError(e instanceof HomeError ? e.code : "SESSION_STORE_UNAVAILABLE", [{ type: "setup.needed" }]);
      throw e;
    }
    const { token, s } = made;
    return { token, sessionId: s.id, state: s.state, entitlements: s.ents, events: [{ type: "session.created", sessionId: s.id } as HomeEvent] };
  }

  /** The same check for a session that has one: never capped (SEC-070); the account must still be the owner's. */
  async function reprove(sessionId: string, input: { code?: unknown; audience?: unknown; nonce?: unknown; ticketFor?: unknown }) {
    const st = await current();
    const s = st.sessions.find((x) => x.id === sessionId && x.kind === "account") ?? fail("SESSION_NOT_FOUND");
    validProof(input);
    if (!(await nonceOk(input.nonce))) fail("NONCE_INVALID");
    if (!st.addresses.includes(input.audience as string)) fail("AUDIENCE_UNKNOWN");
    const p = await proveTake(input.code as string, input.audience as string, input.nonce as string);
    if (p.k !== s.k) fail("NOT_OWNER_ACCOUNT");
    const before = s.state;
    const next = await mutate((x) => {
      const t = x.sessions.find((y) => y.id === sessionId) ?? fail("SESSION_NOT_FOUND");
      Object.assign(t, { pid: p.passId, ticket: p.ticket, ents: p.ents, state: stateOf(p.ents), lastProof: now(), lastCheck: now(), lastUse: now() });
      if (typeof input.ticketFor === "string" && utf8(input.ticketFor).length <= 64) t.tv = input.ticketFor;
      return t;
    });
    const events: HomeEvent[] = next.state !== before ? [{ type: "entitlement.changed", sessionId, state: next.state }] : [];
    return { sessionId, state: next.state, entitlements: next.ents, events };
  }

  /** From memory only (R6): no storage read, no network. Not yet loaded or no such session: unknown / none. */
  function entitlement({ sessionId }: { sessionId: string }): { state: EntitlementState; entitlements: HomeEntitlement[] } {
    const s = state?.sessions.find((x) => x.id === sessionId);
    if (!state) return { state: "unknown", entitlements: [] };
    if (!s || s.kind === "console") return { state: "none", entitlements: [] };
    return { state: s.state, entitlements: s.ents };
  }

  function pushTicket(q: { sessionId?: string; value?: string }): { ticket: string; value: string } | undefined {
    const s = state?.sessions.find((x) => (q.sessionId !== undefined ? x.id === q.sessionId : x.tv !== undefined && x.tv === q.value));
    return s?.ticket && s.tv !== undefined ? { ticket: s.ticket, value: s.tv } : undefined;
  }

  /** selfhosted-form 1.0.3: an account session carries the pass id it hangs on, so the owner's phone can stop that one login (stop(passId)). */
  async function sessions(): Promise<{ id: string; kind: "account" | "console"; appKind: string; passId?: string; state: EntitlementState; created: string; lastUse: string }[]> {
    return (await current()).sessions.map((s) => ({
      id: s.id, kind: s.kind, appKind: s.appKind, ...(s.kind === "account" && s.pid ? { passId: s.pid } : {}),
      state: s.state, created: new Date(s.created).toISOString(), lastUse: new Date(s.lastUse).toISOString(),
    }));
  }

  async function endSession(sessionId: string): Promise<HomeEvent[]> {
    const ended = await mutate((s) => {
      const before = s.sessions.length;
      s.sessions = s.sessions.filter((x) => x.id !== sessionId);
      return before !== s.sessions.length;
    });
    if (!ended) fail("SESSION_NOT_FOUND");
    return [{ type: "session.ended", sessionId }];
  }

  async function addresses() { return [...(await current()).addresses]; }
  async function addAddress(address: string) {
    if (!exactOrigin(address)) fail("LOGIN_INPUT_INVALID");
    return mutate((s) => { if (!s.addresses.includes(address)) s.addresses.push(address); return [...s.addresses]; });
  }
  async function removeAddress(address: string) { return mutate((s) => { s.addresses = s.addresses.filter((a) => a !== address); return [...s.addresses]; }); }

  /** A one-time code for the host's user (64 bits, 10 minutes); only its hash is kept, in memory; each call replaces the last. */
  async function setupCode() {
    await current();
    const code = b64u(randomBytes(8));
    setup = { hash: await hashHex(code), until: now() + SETUP_MS };
    return { code, expiresAt: new Date(setup.until).toISOString() };
  }

  async function status() {
    const s = await current();
    return { capability: "login-billing-home/1", bound: s.owner !== null, enforced: s.enforced };
  }

  // ---- the console: the host's own way in and out, needing no operator ----
  async function consoleIssue() {
    await current();
    const code = b64u(randomBytes(8));
    consoleCodes.set(await hashHex(code), now() + SETUP_MS);
    return { code };
  }

  async function consoleLogin(code: unknown, peer = "") {
    await current();
    // 1.0.2: the form first, then the cap, like step 1 of a proof.
    if (typeof code !== "string" || code.length > 64) fail("LOGIN_INPUT_INVALID");
    cap("console", peer);
    const h = await hashHex(code as string);
    const until = consoleCodes.get(h);
    consoleCodes.delete(h);
    if (!until || until <= now()) fail("LOGIN_CODE_INVALID");
    const { token, s } = await newSession("console", "console");
    await mutate((st) => {
      if (st.owner === null) { st.owner = { console: true }; st.enforced = true; }
      st.sessions.push(s);
    });
    return { token, sessionId: s.id, events: [{ type: "session.created", sessionId: s.id } as HomeEvent] };
  }

  async function consoleList() { return (await sessions()).filter((s) => s.kind === "console"); }
  const consoleRevoke = (sessionId: string) => endSession(sessionId);

  /** Every session ends; the server stays enforced and unbound: open only to a proof with a new setup code. */
  async function resetOwner(): Promise<HomeEvent[]> {
    const ended = await mutate((s) => { const ids = s.sessions.map((x) => x.id); s.sessions = []; s.owner = null; s.enforced = true; return ids; });
    // 1.34: every way in ends, also a setup code shown or a console code issued before the reset.
    setup = undefined;
    consoleCodes.clear();
    return ended.map((sessionId) => ({ type: "session.ended", sessionId }));
  }

  /**
   * The product's timer (about once a minute): use marks, the due ticket checks (10 minutes for a session in use), ends that follow, idle
   * ends. No answer from the operator never ends a session; past the product's window the state reads unknown. Resumable within budgetMs.
   */
  async function sweep({ used = [], streaming = [], budgetMs = 5_000 }: { used?: string[]; streaming?: string[]; budgetMs?: number } = {}) {
    const start = now();
    const st = await current();
    const events: HomeEvent[] = [];
    const inUse = new Set([...used, ...streaming]);
    const t0 = now();
    const updates = new Map<string, Partial<HomeSession>>();
    const ends = new Set<string>();
    for (const s of st.sessions) {
      const lastUse = inUse.has(s.id) ? t0 : s.lastUse;
      if (lastUse !== s.lastUse) updates.set(s.id, { lastUse });
      if (t0 - lastUse > IDLE_MS) { ends.add(s.id); continue; }
      if (s.kind !== "account" || !s.ticket) continue;
      const due = (inUse.has(s.id) || lastUse > s.lastCheck) && t0 - s.lastCheck >= CHECK_MS;
      if (!due || now() - start > budgetMs) continue;
      let answer: { status: number; json: Record<string, unknown> } | undefined;
      try { answer = await operatorCall("ticket/check", { ticket: s.ticket }); } catch { answer = undefined; }
      if (answer?.status === 200) {
        const ents = cleanEnts(answer.json.entitlements);
        const next = stateOf(ents);
        updates.set(s.id, { ...updates.get(s.id), ents, state: next, lastCheck: now() });
        if (next !== s.state) events.push({ type: "entitlement.changed", sessionId: s.id, state: next });
      } else if (answer && answer.status === 401) {
        // ticket_ended (that device stopped, stop-all-others, or past its 14 days) or a ticket the operator cannot read: the session ends.
        ends.add(s.id);
      } else if (config.cannotJudgeMs !== "no limit" && t0 - s.lastCheck > (config.cannotJudgeMs ?? 24 * 3_600_000) && s.state !== "unknown") {
        updates.set(s.id, { ...updates.get(s.id), state: "unknown" });
        events.push({ type: "entitlement.changed", sessionId: s.id, state: "unknown" });
      }
    }
    if (updates.size || ends.size) {
      await mutate((x) => {
        x.sessions = x.sessions.filter((s) => !ends.has(s.id));
        for (const s of x.sessions) Object.assign(s, updates.get(s.id) ?? {});
      });
    }
    for (const sessionId of ends) events.push({ type: "session.ended", sessionId });
    return { events };
  }

  /** The set the stateless guard reads: { v, hashes: token hash -> session id }. */
  function publishedSet() {
    // 1.34: no state loaded (before the first call, after a failed save) is no answer; a version the guard does not know reads cannot judge.
    if (!state) return { v: 0, hashes: {} };
    return { v: 1, hashes: Object.fromEntries(state.sessions.map((s) => [s.th, s.id])) };
  }

  /** The session a bearer header names, or undefined. */
  async function sessionOf(headers: Record<string, string | undefined>): Promise<HomeSession | undefined> {
    const auth = headers["authorization"] ?? headers["Authorization"];
    if (!auth || !/^bearer /i.test(auth)) return undefined;
    const th = await hashHex(auth.slice(7).trim());
    return (await current()).sessions.find((s) => s.th === th);
  }

  return {
    status, setupCode, nonce, prove, reprove, entitlement, pushTicket, sessions, endSession, addresses, addAddress, removeAddress,
    consoleIssue, consoleLogin, consoleList, consoleRevoke, resetOwner, sweep, publishedSet, sessionOf,
  };
}

export type HomePart = ReturnType<typeof createHomePart>;
