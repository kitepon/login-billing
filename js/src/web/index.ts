// Web part: browsers (cookie carrier) and desktop JS clients (bearer + the product's secret store). No server code here.
import qrcode from "qrcode-generator";

/** The QR code for a handoff as an SVG string (error correction M). The product places it on its own screen. */
export function qrSvg(payload: string, cellSize = 6): string {
  const qr = qrcode(0, "M");
  qr.addData(payload);
  qr.make();
  return qr.createSvgTag({ cellSize, margin: cellSize * 4, scalable: true });
}
export const WIRE_VERSION = "v1";
export const RENEWED_PASS_HEADER = "Login-Billing-Pass";

/** Where a desktop client keeps its pass (OS secret store). Browsers use the HttpOnly cookie instead. */
export interface PassStore {
  get(): Promise<string | undefined>;
  set(pass: string): Promise<void>;
  delete(): Promise<void>;
}

export type WebClientOptions = {
  /** URL of the mounted wire prefix, e.g. "https://api.example/auth/v1". */
  baseUrl: string;
  /** "cookie" in a browser (default), "bearer" in a desktop client. */
  carrier?: "cookie" | "bearer";
  store?: PassStore;
  fetch?: typeof fetch;
  pollMs?: number;
};

export class LoginBillingClientError extends Error {
  constructor(readonly code: string, readonly status: number) {
    super(code);
    this.name = "LoginBillingClientError";
  }
}

export type LoginStart = { qrPayload: string; shortCode: string; checkNumber: string; expiresAt: string };

const sleep = (ms: number, signal?: AbortSignal) => new Promise<void>((resolve, reject) => {
  const t = setTimeout(resolve, ms);
  signal?.addEventListener("abort", () => { clearTimeout(t); reject(signal.reason ?? new Error("aborted")); }, { once: true });
});

const LOCAL = new Set(["localhost", "127.0.0.1", "[::1]"]);
/** https only; http only for this machine. */
function checkedBase(url: string): URL {
  const u = new URL(url);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && LOCAL.has(u.hostname))) throw new Error("baseUrl must be https (http only for localhost)");
  return u;
}

/** Errors worth another try while the slot lives: no answer, a server error, or too many requests. */
const transient = (e: unknown) => !(e instanceof LoginBillingClientError) || e.status >= 500 || e.status === 429 || e.status === 0;

export function createWebClient(options: WebClientOptions) {
  const baseOrigin = checkedBase(options.baseUrl).origin;
  const base = options.baseUrl.replace(/\/+$/, "");
  const carrier = options.carrier ?? "cookie";
  const store = options.store;
  if (carrier === "bearer" && !store) throw new Error("bearer carrier needs a PassStore");
  const f = options.fetch ?? ((...a: Parameters<typeof fetch>) => fetch(...a));
  const pollMs = options.pollMs ?? 2000;
  let slot: { slotId: string; takeSecret: string; expiresAt: number } | undefined;

  async function auth(headers: Headers) {
    if (carrier !== "bearer") return;
    const pass = await store!.get();
    if (pass) headers.set("authorization", "Bearer " + pass);
  }

  async function keepRenewed(response: Response) {
    const renewed = response.headers.get(RENEWED_PASS_HEADER);
    if (renewed && carrier === "bearer") await store!.set(renewed);
  }

  async function post(path: string, body: unknown, withPass: boolean, signal?: AbortSignal): Promise<Record<string, unknown>> {
    const headers = new Headers({ "content-type": "application/json" });
    if (withPass) await auth(headers);
    let response: Response;
    try {
      response = await f(base + "/" + path, { method: "POST", headers, body: JSON.stringify(body), credentials: carrier === "cookie" ? "include" : "omit", ...(signal ? { signal } : {}) });
    } catch (e) {
      if (signal?.aborted) throw e;
      throw new LoginBillingClientError("unreachable", 0);
    }
    await keepRenewed(response);
    const json = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    if (!response.ok) throw new LoginBillingClientError(typeof json.error === "string" ? json.error : "internal", response.status);
    return json;
  }

  return {
    /** Starts a handoff. Show qrPayload as a QR code, and shortCode and checkNumber as text. */
    async startLogin(deviceLabel?: string): Promise<LoginStart> {
      const r = await post("handoff/start", { deviceLabel: deviceLabel ?? "" }, false) as { slotId: string; takeSecret: string } & LoginStart;
      slot = { slotId: r.slotId, takeSecret: r.takeSecret, expiresAt: Date.parse(r.expiresAt) };
      return { qrPayload: r.qrPayload, shortCode: r.shortCode, checkNumber: r.checkNumber, expiresAt: r.expiresAt };
    },

    /**
     * Polls until the phone approves (true) or the slot ends (throws slot_gone). Transient errors (no answer, 5xx, 429) keep
     * polling until expiresAt; an abort stops at once and nothing is stored after it.
     */
    async waitForPass(signal?: AbortSignal): Promise<true> {
      if (!slot) throw new LoginBillingClientError("slot_gone", 410);
      const s = slot;
      for (;;) {
        signal?.throwIfAborted();
        if (Date.now() > s.expiresAt) { slot = undefined; throw new LoginBillingClientError("slot_gone", 410); }
        let r: Record<string, unknown> | undefined;
        try {
          r = await post("handoff/take", { slotId: s.slotId, takeSecret: s.takeSecret, carrier }, false, signal);
        } catch (e) {
          signal?.throwIfAborted();
          if (!transient(e)) { slot = undefined; throw e; }
        }
        signal?.throwIfAborted();
        if (r?.status === "ready") {
          slot = undefined;
          if (carrier === "bearer" && typeof r.pass === "string") await store!.set(r.pass);
          return true;
        }
        await sleep(pollMs, signal);
      }
    },

    /** The pass, for desktop clients. Browsers cannot read it (HttpOnly cookie): undefined. */
    async pass(): Promise<string | undefined> {
      return carrier === "bearer" ? store!.get() : undefined;
    },

    /** fetch with the pass attached (base origin only); picks up a renewed pass. Other origins: bad_request, nothing sent. */
    async authorizedRequest(input: string | URL, init: RequestInit = {}): Promise<Response> {
      const target = new URL(input, base + "/");
      if (target.origin !== baseOrigin) throw new LoginBillingClientError("bad_request", 0);
      const headers = new Headers(init.headers);
      await auth(headers);
      const response = await f(target, { ...init, headers, credentials: carrier === "cookie" ? "include" : "omit" });
      await keepRenewed(response);
      return response;
    },

    /** For a product's own HTTP stack (contract 1.8): the Authorization value, only for the base origin and only in bearer mode. */
    async passHeader(url: string | URL): Promise<string | undefined> {
      if (carrier !== "bearer" || new URL(url, base + "/").origin !== baseOrigin) return undefined;
      const pass = await store!.get();
      return pass ? "Bearer " + pass : undefined;
    },

    /** After the product's own call: keeps a renewed pass, drops the pass on a pass_* code; base origin only; with sent, only while that pass is current. */
    async noteResponse(url: string | URL, status: number, headers: Headers, errorCode?: string, sent?: string): Promise<void> {
      if (carrier !== "bearer" || new URL(url, base + "/").origin !== baseOrigin) return;
      const current = await store!.get();
      if (!current || (sent !== undefined && sent.replace(/^Bearer /, "") !== current)) return;
      if (errorCode && /^pass_(invalid|expired|refused)$/.test(errorCode)) { await store!.delete(); return; }
      const renewed = headers.get(RENEWED_PASS_HEADER);
      if (renewed && status >= 200 && status < 400) await store!.set(renewed);
    },

    /** Refuses this device's own pass on the server and forgets it here. When the call did not reach the server, the pass is kept so sign-out can be retried. */
    async signOut(): Promise<void> {
      try {
        await post("signout", {}, true);
      } catch (e) {
        const dead = e instanceof LoginBillingClientError && e.code.startsWith("pass_");
        if (!dead) throw e;
      }
      if (carrier === "bearer") await store!.delete();
    },
  };
}

/** For a store device (or tests): the slot id inside a QR payload. */
export const slotIdFromQr = (payload: string): string | undefined => (/^lbq1:([A-Za-z0-9_-]{22})$/.exec(payload.trim())?.[1]);
