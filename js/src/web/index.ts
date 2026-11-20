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

export function createWebClient(options: WebClientOptions) {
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

  async function post(path: string, body: unknown, withPass: boolean): Promise<Record<string, unknown>> {
    const headers = new Headers({ "content-type": "application/json" });
    if (withPass) await auth(headers);
    const response = await f(base + "/" + path, { method: "POST", headers, body: JSON.stringify(body), credentials: carrier === "cookie" ? "include" : "omit" });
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

    /** Polls until the phone approves (true) or the slot ends (throws slot_gone). */
    async waitForPass(signal?: AbortSignal): Promise<true> {
      if (!slot) throw new LoginBillingClientError("slot_gone", 410);
      const s = slot;
      for (;;) {
        if (Date.now() > s.expiresAt) { slot = undefined; throw new LoginBillingClientError("slot_gone", 410); }
        const r = await post("handoff/take", { slotId: s.slotId, takeSecret: s.takeSecret, carrier }, false).catch((e) => { slot = undefined; throw e; });
        if (r.status === "ready") {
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

    /** fetch with the pass attached; picks up a renewed pass. */
    async authorizedRequest(input: string | URL, init: RequestInit = {}): Promise<Response> {
      const headers = new Headers(init.headers);
      await auth(headers);
      const response = await f(input, { ...init, headers, credentials: carrier === "cookie" ? "include" : "omit" });
      await keepRenewed(response);
      return response;
    },

    /** Refuses this device's own pass on the server and forgets it here. */
    async signOut(): Promise<void> {
      try { await post("signout", {}, true); }
      finally { if (carrier === "bearer") await store!.delete(); }
    },
  };
}

/** For a store device (or tests): the slot id inside a QR payload. */
export const slotIdFromQr = (payload: string): string | undefined => (/^lbq1:([A-Za-z0-9_-]{22})$/.exec(payload.trim())?.[1]);
