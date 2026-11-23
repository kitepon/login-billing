import { LoginBillingError, STATUS, type ErrorCode } from "./errors.js";
import type { Checked, LoginBilling } from "./core.js";
import { StorageFull } from "./storage.js";

export type HandlerOptions = {
  /** Where the product mounts the wire paths, e.g. "/auth/v1". */
  prefix: string;
  /**
   * 1.21: the caller's address for the per-caller limit on the anonymous paths. Default: CF-Connecting-IP (set by Cloudflare).
   * Behind your own proxy, give the address it vouches for. No address: no per-caller limit for that request. Never stored as it is.
   */
  caller?: (request: Request) => string | undefined;
  /** 1.34 (N10): the cookie is always "__Host-" + name (default lb_pass), Path=/, Secure, no Domain; its path is not configurable. */
  cookie?: { name?: string };
  /** Origins allowed to use the browser cookie (exact match, e.g. "https://app.example"). */
  origins?: string[];
};

export const RENEWED_PASS_HEADER = "Login-Billing-Pass";
const MAX_BODY = 65_536;

type Carried = { token: string; carrier: "bearer" | "cookie" };

export function createHandler(lb: LoginBilling, options: HandlerOptions) {
  const prefix = options.prefix.replace(/\/+$/, "");
  // 1.34 (N10): a sibling host cannot set a __Host- cookie, so a planted same-name cookie is never this one.
  const cookieName = "__Host-" + (options.cookie?.name ?? "lb_pass");
  const origins = new Set(options.origins ?? []);
  // 1.21: who is calling, for the per-caller limit. Cloudflare sets CF-Connecting-IP itself; elsewhere the product says where the address is.
  const callerOf = options.caller ?? ((request: Request) => request.headers.get("cf-connecting-ip") ?? undefined);
  // handoff/start is limited inside handoffStart (1.22, F1): only the route knows whether it opened a valid pass from the request.
  const LIMITED = new Set(["signin/nonce", "websignin/start", "prove/take", "ticket/check"]);

  const cookie = (value: string, maxAge: number) => cookieName + "=" + value + "; Path=/; Max-Age=" + maxAge + "; HttpOnly; Secure; SameSite=Strict";

  /** Contract 1.9 section 4. Never reads request.url: behind a TLS-terminating proxy it is http://, not the public origin. */
  function originAllowed(request: Request) {
    const h = request.headers;
    const origin = h.get("origin");
    if (origin !== null) {
      if (origins.has(origin)) return;
    } else if (request.method === "GET" || request.method === "HEAD") {
      const site = h.get("sec-fetch-site");
      if (site === null || site === "same-origin" || site === "none") return;
      if (h.get("sec-fetch-mode") === "navigate" && h.get("sec-fetch-dest") === "document") return;
    }
    throw new LoginBillingError("origin_refused");
  }

  const hasCookie = (request: Request) => (request.headers.get("cookie") ?? "").split(";").some((p) => p.trim().startsWith(cookieName + "="));

  function carried(request: Request): Carried {
    const auth = request.headers.get("authorization");
    if (auth && /^bearer /i.test(auth)) return { token: auth.slice(7).trim(), carrier: "bearer" };
    const raw = request.headers.get("cookie") ?? "";
    for (const part of raw.split(";")) {
      const [name, ...rest] = part.trim().split("=");
      if (name === cookieName && rest.length) {
        originAllowed(request);
        return { token: rest.join("="), carrier: "cookie" };
      }
    }
    throw new LoginBillingError("pass_invalid");
  }

  /** 1.20 handoff: a Bearer pass when one is sent (no browser client signs in by the web way, so no cookie here). */
  function bearer(request: Request): string | undefined {
    const auth = request.headers.get("authorization");
    return auth && /^bearer /i.test(auth) ? auth.slice(7).trim() : undefined;
  }

  function passHeaders(headers: Headers, carrier: "bearer" | "cookie", pass: string | undefined) {
    if (!pass) return;
    if (carrier === "cookie") headers.append("set-cookie", cookie(pass, lb.passLifetimeSeconds));
    else headers.set(RENEWED_PASS_HEADER, pass);
  }

  function json(status: number, body: unknown, headers = new Headers()) {
    headers.set("content-type", "application/json");
    headers.set("cache-control", "no-store");
    return new Response(JSON.stringify(body), { status, headers });
  }

  /** The error answer. Given the request, a pass_* answer to a cookie-carried pass also clears the cookie. */
  function errorResponse(code: ErrorCode, request?: Request) {
    const headers = new Headers();
    const bearer = !!request?.headers.get("authorization")?.match(/^bearer /i);
    if (request && code.startsWith("pass_") && !bearer && hasCookie(request)) headers.append("set-cookie", cookie("", 0));
    return json(STATUS[code], { error: code }, headers);
  }

  /** 1.34 (N11): the cap is applied while the body is read, in bytes: a longer body is never held in memory. */
  async function readBody(request: Request): Promise<Record<string, unknown>> {
    if (Number(request.headers.get("content-length") ?? 0) > MAX_BODY) throw new LoginBillingError("bad_request");
    const chunks: Uint8Array[] = [];
    let size = 0;
    const reader = request.body?.getReader();
    for (;;) {
      const r = await reader?.read();
      if (!r || r.done) break;
      size += r.value.length;
      if (size > MAX_BODY) { await reader!.cancel().catch(() => undefined); throw new LoginBillingError("bad_request"); }
      chunks.push(r.value);
    }
    const bytes = new Uint8Array(size);
    let at = 0;
    for (const c of chunks) { bytes.set(c, at); at += c.length; }
    const text = new TextDecoder().decode(bytes);
    if (!text) return {};
    let value: unknown;
    try { value = JSON.parse(text); } catch { throw new LoginBillingError("bad_request"); }
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new LoginBillingError("bad_request");
    return value as Record<string, unknown>;
  }

  async function route(path: string, request: Request): Promise<Response | undefined> {
    switch (path) {
      case "websignin/start":
        return json(200, await lb.webSignInStart((await readBody(request)) as never, prefix + "/websignin/callback"));
      case "websignin/take":
        return json(200, await lb.webSignInTake((await readBody(request)) as never));
      case "prove/start": {
        const c = carried(request);
        const { renewedPass, ...r } = await lb.proveStart(c.token, (await readBody(request)) as never);
        const headers = new Headers();
        passHeaders(headers, c.carrier, renewedPass);
        return json(200, r, headers);
      }
      case "check": {
        // 1.20: the public face of the pass for client parts (contract 1.18): k, kind, passId, entitlements; a renewal rides in the header.
        const c = carried(request);
        const r = await lb.check(c.token);
        const headers = new Headers();
        passHeaders(headers, c.carrier, r.renewedPass);
        return json(200, { k: r.k, kind: r.kind, passId: r.passId, entitlements: r.entitlements }, headers);
      }
      case "prove/take":
        return json(200, await lb.proveTake((await readBody(request)) as never));
      case "ticket/check":
        return json(200, await lb.ticketCheck((await readBody(request)) as never));
      case "signin/nonce":
        return json(200, await lb.signInNonce());
      case "signin": {
        const b = await readBody(request);
        // 1.34 (N08): the auth-code route calls Google's token endpoint once per request; limited per caller like websignin/start.
        if (b.authCode !== undefined) {
          const caller = callerOf(request);
          if (caller && !(await lb.allow("signin:authcode", caller))) return errorResponse("rate_limited");
        }
        return json(200, await lb.signIn(b as never));
      }
      case "receipt": {
        const c = carried(request);
        const b = await readBody(request);
        const r = await lb.attachReceipt(c.token, b.receipts as never);
        const headers = new Headers();
        if (c.carrier === "cookie") { passHeaders(headers, "cookie", r.pass); return json(200, { entitlements: r.entitlements, credited: r.credited, receiptResults: r.receiptResults }, headers); }
        return json(200, r);
      }
      case "handoff/start":
        return json(200, await lb.handoffStart((await readBody(request)) as never, bearer(request), callerOf(request)));
      case "handoff/approve": {
        const c = carried(request);
        const { renewedPass, ...r } = await lb.handoffApprove(c.token, (await readBody(request)) as never);
        const headers = new Headers();
        passHeaders(headers, c.carrier, renewedPass);
        return json(200, r, headers);
      }
      case "handoff/confirm": {
        const c = carried(request);
        const { renewedPass, ...r } = await lb.handoffConfirm(c.token, (await readBody(request)) as never);
        const headers = new Headers();
        passHeaders(headers, c.carrier, renewedPass);
        return json(200, r, headers);
      }
      case "handoff/take": {
        const b = await readBody(request);
        const asCookie = b.carrier === "cookie";
        if (asCookie) originAllowed(request);
        const r = await lb.handoffTake(b as never, bearer(request));
        if (r.status !== "ready" || !asCookie || !("pass" in r) || !r.pass) return json(200, r);
        const headers = new Headers();
        passHeaders(headers, "cookie", r.pass);
        const { pass: _cookie, ...rest } = r;
        return json(200, rest, headers);
      }
      case "refuse": {
        const c = carried(request);
        const b = await readBody(request);
        return json(200, await lb.refuse(c.token, b.passId as string));
      }
      case "signout": {
        const c = carried(request);
        const r = await lb.signOut(c.token);
        const headers = new Headers();
        if (c.carrier === "cookie") headers.append("set-cookie", cookie("", 0));
        return json(200, r, headers);
      }
      default:
        return undefined;
    }
  }

  /** A redirect of the browser that signed in, or a plain page; never cached, never a referrer. Nothing of the request is echoed. */
  async function callback(q: URLSearchParams): Promise<Response> {
    const headers = new Headers({ "referrer-policy": "no-referrer", "cache-control": "no-store" });
    let r: { location: string } | { page: true };
    try {
      r = await lb.webSignInCallback({ code: q.get("code") ?? undefined, state: q.get("state") ?? undefined, error: q.get("error") ?? undefined });
    } catch {
      r = { page: true };
    }
    if ("location" in r) {
      // A return that is no valid header value (it was accepted at start) ends in the plain page, never a thrown handler (h04).
      try {
        headers.set("location", r.location);
        return new Response(null, { status: 302, headers });
      } catch { /* the plain page below */ }
    }
    headers.set("content-type", "text/plain; charset=utf-8");
    return new Response("This sign-in has ended or was already used. Start the sign-in again in the app.", { status: 400, headers });
  }

  return {
    /** Answers the wire paths under the prefix; anything else: undefined (the product's own routes). */
    async handle(request: Request): Promise<Response | undefined> {
      const path = new URL(request.url).pathname;
      if (!path.startsWith(prefix + "/")) return undefined;
      const rest = path.slice(prefix.length + 1);
      // The one GET that changes state (contract 1.20): guarded by the state value, one use, and the record it belongs to.
      if (request.method === "GET" && rest === "websignin/callback") return callback(new URL(request.url).searchParams);
      if (request.method !== "POST") return undefined;
      try {
        if (LIMITED.has(rest)) {
          const caller = callerOf(request);
          if (caller && !(await lb.allow(rest as never, caller))) return errorResponse("rate_limited");
        }
        return await route(rest, request);
      } catch (error) {
        if (error instanceof LoginBillingError) return errorResponse(error.code, request);
        if (error instanceof StorageFull) return errorResponse("rate_limited");
        // Never echo or log the error itself: it could carry request data.
        return errorResponse("internal");
      }
    },

    /** For the product's own routes: checks the pass (Bearer, or cookie + Origin). Put headers on the product's response (renewal). */
    async authenticate(request: Request): Promise<Checked & { headers: Headers }> {
      const c = carried(request);
      const checked = await lb.check(c.token);
      const headers = new Headers();
      passHeaders(headers, c.carrier, checked.renewedPass);
      return { ...checked, headers };
    },

    errorResponse,
  };
}
