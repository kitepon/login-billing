import { LoginBillingError, STATUS, type ErrorCode } from "./errors.js";
import type { Checked, LoginBilling } from "./core.js";
import { StorageFull } from "./storage.js";

export type HandlerOptions = {
  /** Where the product mounts the wire paths, e.g. "/auth/v1". */
  prefix: string;
  cookie?: { name?: string; path?: string; secure?: boolean };
  /** Origins allowed to use the browser cookie (exact match, e.g. "https://app.example"). */
  origins?: string[];
};

export const RENEWED_PASS_HEADER = "Login-Billing-Pass";
const MAX_BODY = 65_536;

type Carried = { token: string; carrier: "bearer" | "cookie" };

export function createHandler(lb: LoginBilling, options: HandlerOptions) {
  const prefix = options.prefix.replace(/\/+$/, "");
  const cookieName = options.cookie?.name ?? "lb_pass";
  const cookiePath = options.cookie?.path ?? "/";
  const secure = options.cookie?.secure ?? true;
  const origins = new Set(options.origins ?? []);

  const cookie = (value: string, maxAge: number) =>
    cookieName + "=" + value + "; Path=" + cookiePath + "; Max-Age=" + maxAge + "; HttpOnly" + (secure ? "; Secure" : "") + "; SameSite=Strict";

  /** Origin must be an allowed origin. Browsers omit Origin on same-origin GET/HEAD; then Sec-Fetch-Site must say same-origin. */
  function originAllowed(request: Request) {
    const origin = request.headers.get("origin");
    if (origin ? origins.has(origin) : request.headers.get("sec-fetch-site") === "same-origin" && origins.has(new URL(request.url).origin)) return;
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

  async function readBody(request: Request): Promise<Record<string, unknown>> {
    const text = await request.text();
    if (text.length > MAX_BODY) throw new LoginBillingError("bad_request");
    if (!text) return {};
    let value: unknown;
    try { value = JSON.parse(text); } catch { throw new LoginBillingError("bad_request"); }
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new LoginBillingError("bad_request");
    return value as Record<string, unknown>;
  }

  async function route(path: string, request: Request): Promise<Response | undefined> {
    switch (path) {
      case "signin/nonce":
        return json(200, await lb.signInNonce());
      case "signin": {
        const b = await readBody(request);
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
        return json(200, await lb.handoffStart((await readBody(request)) as never));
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
        const r = await lb.handoffTake(b as never);
        if (r.status !== "ready" || !asCookie) return json(200, r);
        const headers = new Headers();
        passHeaders(headers, "cookie", r.pass);
        return json(200, { status: "ready" }, headers);
      }
      case "refuse": {
        const c = carried(request);
        const b = await readBody(request);
        return json(200, await lb.refuse(c.token, b.passId as string));
      }
      case "stop-all-others": {
        const c = carried(request);
        const r = await lb.stopAllOthers(c.token);
        const headers = new Headers();
        if (c.carrier === "cookie") { passHeaders(headers, "cookie", r.pass); return json(200, { ok: true }, headers); }
        return json(200, r);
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

  return {
    /** Answers the wire paths under the prefix; anything else: undefined (the product's own routes). */
    async handle(request: Request): Promise<Response | undefined> {
      const path = new URL(request.url).pathname;
      if (!path.startsWith(prefix + "/")) return undefined;
      if (request.method !== "POST") return undefined;
      try {
        return await route(path.slice(prefix.length + 1), request);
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
