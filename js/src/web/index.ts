// Web part: browsers (cookie carrier) and desktop JS clients (bearer + the product's secret store). No server code here.
import qrcode from "qrcode-generator";
import { b64u, crockford, fromB64u, MAX_PAYLOAD, SECRET_BYTES, starterInput, approverInput, tag, typedForm, verify } from "./binding.js";

/** The QR code for a handoff as an SVG string (error correction M). The product places it on its own screen. */
export function qrSvg(payload: string, cellSize = 6): string {
  const qr = qrcode(0, "M");
  qr.addData(payload);
  qr.make();
  return qr.createSvgTag({ cellSize, margin: cellSize * 4, scalable: true });
}
/** 1.49 (11.12): the guidance after sign-in, word for word (vectors/guidance.json). A product shows `qr` beside its QR and `start` as the one choice of the first device. */
export const LOCAL_GUIDANCE = {
  qr: { ja: "親となる端末（課金操作をするカメラのあるスマートフォンがお勧め）のカメラでQRコードを読んでください。", en: "Scan this QR code with the camera of your parent device (we recommend the smartphone you use for purchases)." },
  start: { ja: "この端末を親にする（はじめて使う）", en: "Make this device the parent (first use)" },
} as const;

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
  /** A monotonic clock in ms (tests); default performance.now(). A checked wait ends 5 minutes after the start answer on this clock. */
  monotonicNow?: () => number;
};

/** A checked handoff ends on the device's own clock, whatever expiresAt the server named (contract 1.17). */
const CHECKED_WAIT_MS = 5 * 60_000;

export class LoginBillingClientError extends Error {
  constructor(readonly code: string, readonly status: number) {
    super(code);
    this.name = "LoginBillingClientError";
  }
}

/** Contract 1.31: whether the server was told of a sign-out (bearer: the device is signed out either way). "delivered": ok or pass_* (already dead), or no pass was kept; "not_delivered": no connection or any other answer, the pass dies unused within 14 days. */
export type SignOutResult = "delivered" | "not_delivered";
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
  const mono = options.monotonicNow ?? (() => performance.now());
  // The handoff secret is held here only, and dropped with the slot when the handoff ends either way.
  /** Counts this client's sign-ins (contract 1.15): a sign-out leaves a sign-in that came in meanwhile as it is. */
  let signIns = 0;
  let slot: { slotId: string; takeSecret: string; expiresAt: number; bind?: { secret: Uint8Array; payload: Uint8Array; until: number } } | undefined;

  /** Sets the kept pass on [headers] (bearer) and answers it, so the answer can be matched to it (1.15). */
  async function auth(headers: Headers): Promise<string | undefined> {
    if (carrier !== "bearer") return undefined;
    const pass = await store!.get();
    if (pass) headers.set("authorization", "Bearer " + pass);
    return pass;
  }

  /** 1.34 (N05): an answer whose final address is not the base origin is not this server's (a followed or opaque redirect). */
  const fromBase = (response: Response) => response.type !== "opaqueredirect" && (!response.url || new URL(response.url).origin === baseOrigin);

  /** 1.34 (N06, 1.15): a renewal is kept only from the base origin and only while the pass it was sent with is still the current one. */
  async function keepRenewed(response: Response, sent: string | undefined) {
    const renewed = response.headers.get(RENEWED_PASS_HEADER);
    if (!renewed || carrier !== "bearer" || !sent || !fromBase(response)) return;
    if ((await store!.get()) === sent) await store!.set(renewed);
  }

  /** withPass: true sends the kept pass (bearer); a string sends that pass. */
  async function post(path: string, body: unknown, withPass: boolean | string, signal?: AbortSignal): Promise<Record<string, unknown>> {
    const headers = new Headers({ "content-type": "application/json" });
    let sent: string | undefined;
    if (typeof withPass === "string") { headers.set("authorization", "Bearer " + withPass); sent = withPass; }
    else if (withPass) sent = await auth(headers);
    let response: Response;
    try {
      // 1.34 (N05): the web part follows no redirect (1.22's F5 rule on the library's own call).
      response = await f(base + "/" + path, { method: "POST", headers, body: JSON.stringify(body), credentials: carrier === "cookie" ? "include" : "omit", redirect: "manual", ...(signal ? { signal } : {}) });
    } catch (e) {
      if (signal?.aborted) throw e;
      throw new LoginBillingClientError("unreachable", 0);
    }
    if (!fromBase(response) || (response.status >= 300 && response.status < 400)) throw new LoginBillingClientError("bad_response", response.status);
    await keepRenewed(response, sent);
    const json = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    if (!response.ok) throw new LoginBillingClientError(typeof json.error === "string" ? json.error : "internal", response.status);
    return json;
  }

  /** Bearer: a pass taken in a check that failed is never kept, and it is refused at the server. */
  async function signOutTaken(taken: string | undefined) {
    if (!taken) return;
    const headers = new Headers({ "content-type": "application/json", authorization: "Bearer " + taken });
    try { await f(base + "/signout", { method: "POST", headers, body: "{}", credentials: "omit", redirect: "manual" }); } catch { /* it ends with its approver's login at the latest */ }
  }

  return {
    /**
     * Starts a handoff. Show qrPayload as a QR code, and shortCode and checkNumber as text.
     * With [payload] (at most 1024 bytes, an empty one included) the handoff is checked end to end (contract 1.17): the QR and the
     * typed code carry a one-time secret the server never sees, and waitForPass returns the approving device's payload.
     */
    async startLogin(deviceLabel?: string, payload?: Uint8Array): Promise<LoginStart> {
      slot = undefined;
      if (payload === undefined) {
        const r = await post("handoff/start", { deviceLabel: deviceLabel ?? "" }, false) as { slotId: string; takeSecret: string } & LoginStart;
        slot = { slotId: r.slotId, takeSecret: r.takeSecret, expiresAt: Date.parse(r.expiresAt) };
        return { qrPayload: r.qrPayload, shortCode: r.shortCode, checkNumber: r.checkNumber, expiresAt: r.expiresAt };
      }
      if (!(payload instanceof Uint8Array) || payload.length > MAX_PAYLOAD) throw new LoginBillingClientError("bad_request", 0);
      const secret = crypto.getRandomValues(new Uint8Array(SECRET_BYTES));
      const own = payload.slice();
      const body = { deviceLabel: deviceLabel ?? "", payload: b64u(own), tag: b64u(await tag(secret, starterInput(own))) };
      const r = await post("handoff/start", body, false) as { slotId: string; takeSecret: string } & LoginStart;
      slot = { slotId: r.slotId, takeSecret: r.takeSecret, expiresAt: Date.parse(r.expiresAt), bind: { secret, payload: own, until: mono() + CHECKED_WAIT_MS } };
      // qrPayload and shortCode carry the secret: readable, but left out of JSON, console output and object spread (contract 1.17 N2).
      const start = { checkNumber: r.checkNumber, expiresAt: r.expiresAt } as LoginStart;
      Object.defineProperties(start, {
        qrPayload: { value: "lbq2:" + r.slotId + "." + crockford(secret), enumerable: false },
        shortCode: { value: typedForm(r.shortCode, secret), enumerable: false },
      });
      return start;
    },

    /**
     * Polls until the phone approves or the slot ends (throws slot_gone). Transient errors (no answer, 5xx, 429) keep
     * polling until expiresAt; an abort stops at once and nothing is stored after it.
     * Checked handoff: answers the approving device's payload after its tag checked; a missing or wrong tag throws binding_failed,
     * keeps no pass and signs the taken one out. Otherwise: true.
     */
    async waitForPass(signal?: AbortSignal): Promise<true | Uint8Array> {
      if (!slot) throw new LoginBillingClientError("slot_gone", 410);
      const s = slot;
      try {
        for (;;) {
          signal?.throwIfAborted();
          if (Date.now() > s.expiresAt || (s.bind && mono() > s.bind.until)) throw new LoginBillingClientError("slot_gone", 410);
          let r: Record<string, unknown> | undefined;
          try {
            r = await post("handoff/take", { slotId: s.slotId, takeSecret: s.takeSecret, carrier }, false, signal);
          } catch (e) {
            signal?.throwIfAborted();
            if (!transient(e)) throw e;
          }
          signal?.throwIfAborted();
          if (r?.status === "ready") {
            const taken = typeof r.pass === "string" ? r.pass : undefined;
            if (s.bind) {
              let theirs: Uint8Array | undefined;
              try { theirs = typeof r.payload === "string" ? fromB64u(r.payload) : undefined; } catch { theirs = undefined; }
              const ok = theirs !== undefined && await verify(s.bind.secret, approverInput(s.slotId, s.bind.payload, theirs), r.tag);
              const take = { slotId: s.slotId, takeSecret: s.takeSecret, carrier };
              if (!ok) {
                // Cookie carrier: the server held the slot and set no cookie; dropping it is best effort, a held slot ends at its time anyway.
                if (carrier === "cookie") await post("handoff/take", { ...take, accept: false }, false).catch(() => undefined);
                else await signOutTaken(taken);
                throw new LoginBillingClientError("binding_failed", 0);
              }
              // Only now the cookie (contract 1.17 N1). A lost answer is not retried: the slot is gone and the login starts again.
              if (carrier === "cookie") await post("handoff/take", { ...take, accept: true }, false, signal);
              if (carrier === "bearer" && taken) { await store!.set(taken); signIns++; }
              return theirs!;
            }
            if (carrier === "bearer" && taken) { await store!.set(taken); signIns++; }
            return true;
          }
          await sleep(pollMs, signal);
        }
      } finally {
        if (slot === s) slot = undefined;
      }
    },

    /** The pass, for desktop clients. Browsers cannot read it (HttpOnly cookie): undefined. */
    async pass(): Promise<string | undefined> {
      return carrier === "bearer" ? store!.get() : undefined;
    },

    /** fetch with the pass attached (base origin only), following no redirect; picks up a renewed pass of the pass it sent. Other origins: bad_request, nothing sent. */
    async authorizedRequest(input: string | URL, init: RequestInit = {}): Promise<Response> {
      const target = new URL(input, base + "/");
      if (target.origin !== baseOrigin) throw new LoginBillingClientError("bad_request", 0);
      const headers = new Headers(init.headers);
      const sent = await auth(headers);
      // 1.34 (N05): no redirect is followed; a 3xx goes back to the product as it is, and keeps nothing.
      const response = await f(target, { ...init, headers, credentials: carrier === "cookie" ? "include" : "omit", redirect: "manual" });
      await keepRenewed(response, sent);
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

    /**
     * Contract 1.31. Bearer: asks the server once to refuse this device's pass, then forgets it here whatever the answer; the result says
     * whether the server was told. Cookie: only the server can remove the HttpOnly cookie, so a sign-out that did not reach it throws and
     * the person is still signed in (try again; the cookie ends after 14 unused days).
     */
    async signOut(): Promise<SignOutResult> {
      const at = signIns;
      // 1.22: an unreadable record is not sent anywhere, only removed.
      let sent: string | undefined;
      if (carrier === "bearer") try { sent = await store!.get(); } catch { sent = undefined; }
      let result: SignOutResult = "delivered";
      if (carrier === "cookie" || sent) {
        try {
          await post("signout", {}, sent ?? true);
        } catch (e) {
          if (!(e instanceof LoginBillingClientError && e.code.startsWith("pass_"))) {
            if (carrier === "cookie") throw e;
            result = "not_delivered";
          }
        }
      }
      if (carrier === "bearer" && signIns === at) await store!.delete();
      return result;
    },
  };
}

/** For a store device (or tests): the slot id inside a QR payload. */
export const slotIdFromQr = (payload: string): string | undefined => (/^lbq[12]:([A-Za-z0-9_-]{22})(?:\.[0-9A-Z]{16})?$/.exec(payload.trim())?.[1]);
