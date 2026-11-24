import { Answers } from "./answers.js";
import { b64u, constantTimeEqual, fromB64u, hex, hmacSha256, keyBytes, randomBytes, sha256, utf8 } from "./crypto.js";
import { fail, LoginBillingError } from "./errors.js";
import { subjectFromGoogleCode, type GoogleCodeConfig } from "./googlecode.js";
import { IdTokens } from "./idtoken.js";
import { deriveKWith, isK, type Provider } from "./k.js";
import { newPassId, PassCodec, passIdBelongsTo, TicketCodec, type Kind, type PassBody, type PassKeys, type PassKind, type Ref, type Store } from "./pass.js";
import type { Storage } from "./storage.js";
import { AppleStore, type AppleStoreConfig } from "./stores/apple.js";
import { GoogleStore, type GoogleStoreConfig } from "./stores/google.js";
import { ReceiptInvalid, StoreUnreachable, type Answer, type StoreClient } from "./stores/types.js";
import { CodeExchange, providerUrl, returnAllowed, withParam, type WebSignInConfig } from "./websignin.js";
import { defaultLog, REASONS, webFailureLine, type LogLine } from "./log.js";

export type Product = { productId: string; store: Store; kind: Kind };
export type Receipt = { store: "apple"; transactionId: string } | { store: "google"; productId: string; purchaseToken: string };
export type ReceiptResult = { result: "attached" | "ended" | "other_account" | "invalid" | "store_unreachable" };
export type Entitlement = { productId: string; kind: "subscription" | "one_time"; store: Store | "exempt"; expiresAt?: string };
export type Credited = { purchaseId: string; productId: string; quantity: number };

/** The paths the server part limits per caller (1.21): anonymous, and either writing to storage or answering about an account. */
export type LimitedPath = "signin/nonce" | "handoff/start" | "handoff/start:signed" | "websignin/start" | "prove/take" | "ticket/check" | "receipt" | "prove/start" | "signin:authcode" | "handoff/approve:code";
const LIMITS: Record<LimitedPath, { limit: number; windowSeconds: number }> = {
  "signin/nonce": { limit: 30, windowSeconds: 60 },
  "handoff/start": { limit: 10, windowSeconds: 60 },
  // 1.22 (F1): per pass id, for a start whose signed pass the route opened.
  "handoff/start:signed": { limit: 10, windowSeconds: 60 },
  "websignin/start": { limit: 10, windowSeconds: 60 },
  "prove/take": { limit: 30, windowSeconds: 60 },
  "ticket/check": { limit: 60, windowSeconds: 60 },
  // 1.34 (N07): per pass id, counted per receipt (a receipt is what costs store calls); a call with no receipt counts nothing.
  "receipt": { limit: 60, windowSeconds: 60 },
  // 1.34 (N02): per pass id; every proof start writes one record into a budget all accounts share.
  "prove/start": { limit: 10, windowSeconds: 60 },
  // 1.34 (N08): per caller, as websignin/start; each try is one call to Google's token endpoint.
  "signin:authcode": { limit: 10, windowSeconds: 60 },
  // 1.34 (h05, as amended at the re-check of 0.19.2): short-code tries per approving pass id, counted in storage so the bound holds across
  // isolates; right tries count too, so 20 (a person who approves a sixth device by code is not refused; 20 against a 40-bit code changes nothing).
  "handoff/approve:code": { limit: 20, windowSeconds: 300 },
};

export type LoginBillingConfig = {
  /** Accepted id-token audiences: Apple bundle ids, Google client ids. googleCode turns on the Google id-only route (off when absent). */
  signIn: { apple?: string[]; google?: string[]; googleCode?: GoogleCodeConfig };
  stores?: { apple?: AppleStoreConfig; google?: GoogleStoreConfig };
  products: Product[];
  kKey: Uint8Array | string;
  passKeys: PassKeys;
  exemptK?: string[];
  /** Entitlements of exempt K (and of everyone with billing "off"). Default: every subscription and one_time product. */
  exemptProducts?: string[];
  billing?: "store" | "off";
  passLifetimeDays?: number;
  renewAfterHours?: number;
  storeAnswerMinutes?: number;
  handoffMinutes?: number;
  /** 1.20: web sign-in (off when absent). */
  webSignIn?: WebSignInConfig;
  /** 1.20: "on" (default) while installed apps still log devices in by the old handoff; "off" refuses handoff/start without a pass. */
  oldHandoff?: "on" | "off";
  webLoginMinutes?: number;
  resultCodeSeconds?: number;
  proofCodeSeconds?: number;
  ticketDays?: number;
  /** 1.21: requests per caller and window on the anonymous paths, counted in storage (Storage.hit). Defaults: see LIMITS. */
  limits?: Partial<Record<LimitedPath, { limit: number; windowSeconds: number }>>;
  storage: Storage;
  /** 1.21: where the server part's one kind of line goes (a failed web sign-in's reason); default console.warn. */
  log?: LogLine;
  /** Consumables only. Must be safe to call twice with the same purchaseId. */
  credit?: (k: string, item: Credited) => Promise<void>;
  fetch?: typeof fetch;
  now?: () => number;
};

/** Public outputs (contract 1.18): k, kind, passId, entitlements, renewedPass. pid (= passId), label and refs are not part of the contract and may change. */
/** A login ended by the server part (contract 1.19): one pass, or every pass of K except the new one. Nothing is stored for it. */
/** 1.19; 1.32 adds { k, all: true }: every login of K ended (endAllLogins). */
export type PassEnded = { k: string; passId: string } | { k: string; allExcept: string } | { k: string; all: true };

export type Checked = { k: string; kind: PassKind; passId: string; pid: string; label: string; refs: Ref[]; entitlements: Entitlement[]; renewedPass?: string };

/** sp/st: the starter's payload and tag, ap/at: the approver's (contract 1.17). Stored and handed on, never read. */
type Bound = { payload: string; tag: string };
/** held: a checked slot answered once to a cookie take (its tags, no cookie yet; contract 1.17 N1). */
/** sk / spid (1.20): the starter's account and pass id; refs: the approver's contracts, kept at confirm for the re-issue at take. */
type Slot = { label: string; check: string; take: string; code: string; state: "open" | "seen" | "ready"; seenBy?: string; pass?: string; tries: number; until: number; sp?: Bound; ap?: Bound; held?: true; sk?: string; spid?: string; refs?: Ref[] };

const MAX_PAYLOAD = 1024;
/** Both or neither; base64url of at most 1024 bytes and of exactly 32 bytes. Only the sizes are looked at. */
function bound(input: { payload?: unknown; tag?: unknown } | undefined): Bound | undefined {
  const payload = input?.payload, tag = input?.tag;
  if (payload === undefined && tag === undefined) return undefined;
  const ok = (v: unknown, max: number, exact?: number) => {
    if (typeof v !== "string" || !/^[A-Za-z0-9_-]*$/.test(v) || v.length > Math.ceil((max * 4) / 3)) return false;
    try { const n = fromB64u(v).length; return exact === undefined ? n <= max : n === exact; } catch { return false; }
  };
  if (!ok(payload, MAX_PAYLOAD) || !ok(tag, 32, 32)) return fail("bad_request");
  return { payload: payload as string, tag: tag as string };
}

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const MAX_TAKE_TRIES = 5;
const MAX_RECEIPTS = 20;
const NONCE_MS = 5 * 60_000;
/** 1.33: a pass and a ticket end this long before the refusal records they may have missed. */
const HOUR_MS = 3_600_000;

const cleanLabel = (v: unknown) => (typeof v === "string" ? v.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, 64) : "");
/**
 * 1.34 (N09): the key of a caller's limit. An IPv6 address counts by its /64 (one site or one phone holds a whole /64), an IPv4-mapped
 * address as its IPv4 address; anything else (IPv4, or a product's own caller value) as given.
 */
export function callerKey(caller: string): string {
  const v4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(caller);
  if (v4) return v4[1]!;
  if (!caller.includes(":") || !/^[0-9a-f:.%a-z]+$/i.test(caller)) return caller;
  const [head = "", tail = ""] = caller.split("%")[0]!.toLowerCase().split("::");
  const left = head ? head.split(":") : [];
  const right = caller.includes("::") ? (tail ? tail.split(":") : []) : [];
  const groups = caller.includes("::") ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right] : left;
  if (groups.length < 4 || groups.slice(0, 4).some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return caller;
  return groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, "")).join(":") + "::/64";
}

export const normalizeShortCode = (v: string) => v.toUpperCase().replace(/[\s-]/g, "").replace(/[IL]/g, "1").replace(/O/g, "0");

function randomBelow(n: number): number {
  const limit = 65536 - (65536 % n);
  for (;;) {
    const r = randomBytes(2);
    const v = (r[0]! << 8) | r[1]!;
    if (v < limit) return v % n;
  }
}

function shortCode(): string {
  const b = randomBytes(5);
  let bits = 0n;
  for (const x of b) bits = (bits << 8n) | BigInt(x);
  let out = "";
  for (let i = 7; i >= 0; i--) out += CROCKFORD[Number((bits >> BigInt(i * 5)) & 31n)];
  return out;
}

// One contract per store and id: an Apple change of product inside a subscription group keeps the id (SEC-060).
// A Google one-time purchase can state several products under one token (1.34, productsv2): there the product tells refs apart too.
const sameRef = (a: Ref, b: Ref) => a.store === b.store && a.id === b.id && (a.store !== "google" || a.kind === "subscription" || a.productId === b.productId);

const GOOGLE_ID_SUFFIX = ".apps.googleusercontent.com";
const fullGoogleId = (id: string) => (id.endsWith(GOOGLE_ID_SUFFIX) ? id : id + GOOGLE_ID_SUFFIX);

export function createLoginBilling(config: LoginBillingConfig) {
  const now = config.now ?? Date.now;
  const rawFetch = config.fetch ?? ((...a: Parameters<typeof fetch>) => fetch(...a));
  /**
   * Every call the server part makes goes through here (1.21, Mint's ruling on BellTeam's Worker): redirect "manual", which workerd accepts
   * ("error" it refuses), and any 3xx is refused here, so no answer is ever taken from, and no bearer ever sent to, a place it redirects to.
   * A browser-style opaque redirect counts as one too.
   */
  const fetchFn = (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
    const res = await rawFetch(input, { ...init, redirect: "manual" });
    if ((res.status >= 300 && res.status < 400) || res.type === "opaqueredirect") throw new Error("redirect refused");
    return res;
  }) as typeof fetch;
  const kKey = keyBytes(config.kKey);
  if (kKey.length < 32) throw new Error("kKey must be at least 32 bytes");
  const codec = new PassCodec(config.passKeys);
  for (const k of config.exemptK ?? []) if (!isK(k.toLowerCase())) throw new Error("exemptK must hold K values (lowercase UUIDs)");
  const tokens = new IdTokens(fetchFn, now);
  const lifetimeMs = (config.passLifetimeDays ?? 14) * 86_400_000;
  const renewMs = (config.renewAfterHours ?? 24) * 3_600_000;
  const handoffMs = (config.handoffMinutes ?? 5) * 60_000;
  // 1.27: a Google client id may come without ".apps.googleusercontent.com"; an id token's aud is always the full form, so it is completed once here.
  const web = config.webSignIn?.google ? { ...config.webSignIn, google: { ...config.webSignIn.google, clientId: fullGoogleId(config.webSignIn.google.clientId) } } : config.webSignIn;
  const googleIds = config.signIn.google?.map(fullGoogleId);
  const googleCode = config.signIn.googleCode && { ...config.signIn.googleCode, clientId: fullGoogleId(config.signIn.googleCode.clientId) };
  const webLoginMs = (config.webLoginMinutes ?? 10) * 60_000;
  const resultMs = (config.resultCodeSeconds ?? 60) * 1000;
  const proofMs = (config.proofCodeSeconds ?? 60) * 1000;
  const ticketMs = (config.ticketDays ?? 14) * 86_400_000;
  // 1.33: a ticket never outlives a pass, so never the refusal records (a configuration mistake, seen at the first start).
  if (ticketMs > lifetimeMs) throw new Error("ticketDays must not exceed passLifetimeDays");
  const oldHandoff = config.oldHandoff !== "off";
  const tickets = new TicketCodec(config.passKeys);
  const exchange = web ? new CodeExchange(web, fetchFn, now) : undefined;
  if (web && !/^https:\/\/[^/]+$/.test(web.publicOrigin) && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(web.publicOrigin)) throw new Error("webSignIn.publicOrigin must be an https origin");
  /** Accepted id-token audiences: the product's lists plus, from 1.20, the web clients of web sign-in (so a product lists neither twice). */
  const audiencesFor = (provider: Provider): string[] => [
    ...((provider === "google" ? googleIds : config.signIn.apple) ?? []),
    ...(provider === "google" && web?.google ? [web.google.clientId] : []),
    ...(provider === "apple" && web?.apple ? [web.apple.servicesId] : []),
  ];
  const answers = new Answers((config.storeAnswerMinutes ?? 10) * 60_000, now);
  const stores: Partial<Record<Store, StoreClient>> = {
    ...(config.stores?.apple ? { apple: new AppleStore(config.stores.apple, fetchFn, now) } : {}),
    ...(config.stores?.google ? { google: new GoogleStore(config.stores.google, fetchFn, now) } : {}),
  };
  const billingOff = config.billing === "off";
  const exempt = new Set((config.exemptK ?? []).map((k) => k.toLowerCase()));
  const exemptEntitlements: Entitlement[] = config.products
    .filter((p) => p.kind !== "consumable" && (config.exemptProducts ? config.exemptProducts.includes(p.productId) : true))
    .filter((p, i, all) => all.findIndex((q) => q.productId === p.productId && q.kind !== "consumable") === i)
    .map((p) => ({ productId: p.productId, kind: p.kind as "subscription" | "one_time", store: "exempt" }));
  const noneListeners: ((k: string) => void)[] = [];
  const endedListeners: ((event: PassEnded) => void)[] = [];
  /** After the refusal is written. A listener that throws never fails the call; nothing is retried. */
  function passEnded(event: PassEnded) {
    for (const listener of endedListeners) {
      // 1.34: an async listener that rejects later must not stop a Node process either.
      try { Promise.resolve(listener(event)).catch(() => undefined); } catch { /* the product's own failure */ }
    }
  }

  const product = (store: Store, productId: unknown) => config.products.find((p) => p.store === store && p.productId === productId);
  const deriveK = (provider: Provider, subject: string) => deriveKWith(kKey, provider, subject);

  /**
   * iat (login start) is always given: a sign-in gives its own; a pass issued on the authority of a pass gives that pass's,
   * so it never starts later than its source and dies with it at any later stop (contract 1.15, SEC-058).
   * ren (1.33): the time the issuing call took before it read the refusal records (a sign-in: its login start), never the moment
   * of issuing, so a record written while the call ran outlives the pass.
   */
  function issue(body: Omit<PassBody, "ren">, ren: number): Promise<string> {
    return codec.seal({ ...body, ren });
  }

  /** Opens the pass and applies refusal, notBefore (stop all others) and lifetime; does not ask any store. */
  async function openValid(token: string): Promise<PassBody> {
    const body = await codec.open(token);
    if (await config.storage.get("refused:" + body.pid)) fail("pass_refused");
    const notBefore = await config.storage.get("notbefore:" + body.k);
    if (notBefore && body.iat < Number(notBefore)) fail("pass_refused");
    // 1.33: an hour before the records it may have missed would go (clocks between places, a storage's coarse expiry).
    if (now() - body.ren > lifetimeMs - HOUR_MS) fail("pass_expired");
    return body;
  }

  /** Only a pass from signIn (a phone with the store receipt) may act for the account. */
  async function openStore(token: string): Promise<PassBody> {
    const body = await openValid(token);
    if (body.kind !== "store") fail("not_store_device");
    return body;
  }

  /** Live entitlements, and the refs worth keeping: dead ones and other marks are dropped, unknown ones kept. */
  async function evaluate(k: string, refs: Ref[]): Promise<{ entitlements: Entitlement[]; kept: Ref[] }> {
    if (billingOff || exempt.has(k)) return { entitlements: exemptEntitlements, kept: refs };
    const out = new Map<string, Entitlement>();
    const kept: Ref[] = [];
    for (const ref of refs) {
      const client = stores[ref.store];
      if (!client) continue;
      const a = await answers.ask(client, ref);
      if (a !== "unknown" && (!a.alive || (a.mark && a.mark !== k))) continue;
      kept.push(ref);
      // The product the store states now, not the one written in the pass; one the configuration does not sell is not listed (SEC-060).
      const p = product(ref.store, a !== "unknown" ? a.productId : ref.productId);
      if (!p || p.kind === "consumable") continue;
      const e: Entitlement = { productId: p.productId, kind: p.kind, store: ref.store, ...(a !== "unknown" && a.expiresAt ? { expiresAt: a.expiresAt } : {}) };
      const prev = out.get(p.productId);
      if (!prev || (prev.expiresAt && (!e.expiresAt || e.expiresAt > prev.expiresAt))) out.set(p.productId, e);
    }
    return { entitlements: [...out.values()], kept };
  }

  function noteK(k: string, entitlements: Entitlement[]) {
    answers.setK(k, entitlements.length ? "active" : "none");
    if (entitlements.length) return;
    for (const listener of noneListeners) {
      try { Promise.resolve(listener(k)).catch(() => undefined); } catch { /* a listener's failure is the product's; it never breaks the request */ }
    }
  }

  async function check(token: string): Promise<Checked> {
    const t0 = now();
    const body = await openValid(token);
    const { entitlements, kept } = await evaluate(body.k, body.refs);
    noteK(body.k, entitlements);
    const changed = kept.length !== body.refs.length;
    const renewedPass = changed || now() - body.ren > renewMs ? await issue({ k: body.k, kind: body.kind, refs: kept, pid: body.pid, label: body.label, iat: body.iat }, t0) : undefined;
    return { k: body.k, kind: body.kind, passId: body.pid, pid: body.pid, label: body.label, refs: kept, entitlements, ...(renewedPass ? { renewedPass } : {}) };
  }

  const verdict = (result: ReceiptResult["result"]) => ({ result });

  /** One receipt: learns which contract it names, asks the store, checks the mark; acknowledges / consumes at Google. Never throws for a receipt. */
  /** One receipt's verdict; a Google one-time purchase may state several lines (refs, credits). */
  type Judged = { result: ReceiptResult["result"]; ref?: Ref; credited?: Credited; refs?: Ref[]; credits?: Credited[] };

  async function readReceipt(k: string, receipt: Receipt): Promise<Judged> {
    try {
      return await judge(k, receipt);
    } catch (error) {
      if (error instanceof ReceiptInvalid) return verdict("invalid");
      // Store down, a malformed answer, or the product's credit() failing: the client keeps the receipt and sends it again.
      if (error instanceof StoreUnreachable || error instanceof LoginBillingError) return verdict("store_unreachable");
      return verdict("store_unreachable");
    }
  }

  async function judge(k: string, receipt: Receipt): Promise<Judged> {
    if (!receipt || typeof receipt !== "object") return verdict("invalid");
    if (receipt.store === "apple") {
      const apple = stores.apple as AppleStore | undefined;
      if (!apple || typeof receipt.transactionId !== "string") return verdict("invalid");
      const { tx, sandbox } = await apple.transaction(receipt.transactionId);
      const p = product("apple", tx.productId);
      if (!p || !tx.originalTransactionId || !tx.transactionId) return verdict("invalid");
      const foreign = !!tx.appAccountToken && tx.appAccountToken.toLowerCase() !== k;
      if (p.kind === "consumable") {
        // ended is judged before the mark (contract 1.13): a refunded purchase leaves every device, whoever bought it.
        if (tx.revocationDate) return verdict("ended");
        if (foreign) return verdict("other_account");
        if (!config.credit) return verdict("invalid");
        const item = { purchaseId: "apple:" + tx.transactionId, productId: p.productId, quantity: tx.quantity ?? 1 };
        await config.credit(k, item);
        return { result: "attached", credited: item };
      }
      const ref: Ref = { store: "apple", kind: p.kind, id: tx.originalTransactionId, productId: p.productId, ...(sandbox ? { sandbox: true as const } : {}) };
      const a = await apple.ask(ref);
      if (a.ended) return verdict("ended");
      if (foreign || (a.mark && a.mark !== k)) return verdict("other_account");
      answers.remember(ref, a);
      return a.alive ? { result: "attached", ref } : verdict("invalid");
    }
    if (receipt.store === "google") {
      const google = stores.google as GoogleStore | undefined;
      const p = product("google", receipt.productId);
      if (!google || !p || typeof receipt.purchaseToken !== "string" || !receipt.purchaseToken || receipt.purchaseToken.length > 4096) return verdict("invalid");
      const token = receipt.purchaseToken;
      if (p.kind === "subscription") {
        const sub = await google.subscription(token);
        if (!sub || !sub.lineItems?.some((l) => l.productId === p.productId)) return verdict("invalid");
        const a = GoogleStore.subscriptionAnswer(p.productId, sub, now());
        if (a.ended) return verdict("ended");
        if (a.mark && a.mark !== k) return verdict("other_account");
        if (!a.alive) return verdict("invalid");
        if (sub.acknowledgementState === "ACKNOWLEDGEMENT_STATE_PENDING") await google.acknowledge("subscription", p.productId, token);
        const ref: Ref = { store: "google", kind: "subscription", id: token, productId: p.productId };
        answers.remember(ref, a);
        return { result: "attached", ref };
      }
      // 1.34 (N03): the products are the lines the store states (productsv2); the one the device named only chose this path.
      const purchase = await google.product(token);
      const lines = (purchase?.productLineItem ?? []).flatMap((l) => {
        const q = product("google", l.productId);
        return q && q.kind !== "subscription" ? [{ q, l }] : [];
      });
      if (!purchase || !lines.length) return verdict("invalid");
      const a = GoogleStore.productAnswer(lines[0]!.q.productId, purchase);
      if (a.ended) return verdict("ended");
      if (a.mark && a.mark !== k) return verdict("other_account");
      if (!a.alive) return verdict("invalid");
      if (lines.some(({ q }) => q.kind === "consumable") && !config.credit) return verdict("invalid");
      const refs: Ref[] = [];
      const credited: Credited[] = [];
      const order = purchase.orderId ?? hex(await sha256(utf8(token))).slice(0, 32);
      for (const [i, { q, l }] of lines.entries()) {
        if (q.kind === "consumable") {
          const item = { purchaseId: "google:" + order + (i ? ":" + i : ""), productId: q.productId, quantity: l.productOfferDetails?.quantity ?? 1 };
          await config.credit!(k, item);
          if (l.productOfferDetails?.consumptionState !== "CONSUMPTION_STATE_CONSUMED") await google.consume(q.productId, token);
          credited.push(item);
        } else {
          const ref: Ref = { store: "google", kind: "one_time", id: token, productId: q.productId };
          answers.remember(ref, GoogleStore.productAnswer(q.productId, purchase));
          refs.push(ref);
        }
      }
      if (refs.length && purchase.acknowledgementState === "ACKNOWLEDGEMENT_STATE_PENDING") await google.acknowledge("one_time", refs[0]!.productId, token);
      return { result: "attached", refs, credits: credited };
    }
    return verdict("invalid");
  }

  async function readReceipts(k: string, receipts: unknown, refs: Ref[]) {
    if (receipts !== undefined && !Array.isArray(receipts)) fail("bad_request");
    const list = (receipts ?? []) as Receipt[];
    if (list.length > MAX_RECEIPTS) fail("bad_request");
    const credited: Credited[] = [];
    const receiptResults: ReceiptResult[] = [];
    const merged = [...refs];
    for (const r of list) {
      if (billingOff) { receiptResults.push(verdict("invalid")); continue; }
      const got = await readReceipt(k, r);
      receiptResults.push(verdict(got.result));
      credited.push(...(got.credited ? [got.credited] : []), ...(got.credits ?? []));
      for (const ref of [...(got.ref ? [got.ref] : []), ...(got.refs ?? [])]) {
        const at = merged.findIndex((x) => sameRef(x, ref));
        if (at >= 0) merged.splice(at, 1);
        merged.push(ref); // newest last: the pass keeps the newest when it must drop refs
      }
    }
    return { refs: merged, credited, receiptResults };
  }

  /** A nonce for one sign-in: 5 minutes, single use. */
  async function signInNonce() {
    const nonce = b64u(randomBytes(16));
    await config.storage.put("nonce:" + nonce, "1", NONCE_MS);
    return { nonce, expiresAt: new Date(now() + NONCE_MS).toISOString() };
  }

  async function subjectOf(input: { provider: Provider; idToken?: string; authCode?: string; nonce?: string }): Promise<string> {
    if (input?.provider === "google" && input.authCode !== undefined) {
      if (!googleCode) return fail("signin_invalid");
      return subjectFromGoogleCode(googleCode, input.authCode, tokens, fetchFn);
    }
    const audiences = input && (input.provider === "apple" || input.provider === "google") ? audiencesFor(input.provider) : undefined;
    if (!audiences?.length || typeof input.idToken !== "string") return fail("signin_invalid");
    if (typeof input.nonce !== "string" || !/^[A-Za-z0-9_-]{22}$/.test(input.nonce)) return fail("signin_invalid");
    // Single use: the nonce is gone before the token is even looked at; take, so two parallel sign-ins cannot both spend it.
    if (!(await config.storage.take("nonce:" + input.nonce))) return fail("signin_invalid");
    return tokens.subject(input.provider, input.idToken, audiences, input.nonce);
  }

  /**
   * The pass the device kept until this sign-in: refused now. One that cannot be refused (unreadable, expired, storage full) never fails the sign-in.
   */
  async function refuseReplaced(token: unknown) {
    if (typeof token !== "string" || token.length > 8192) return;
    try {
      const body = await codec.open(token);
      await config.storage.put("refused:" + body.pid, "1", lifetimeMs);
      passEnded({ k: body.k, passId: body.pid });
    } catch { /* nothing to refuse, or no room: the sign-in stands */ }
  }

  /**
   * A new login of K: a new pass id and its start. Stop all others takes its authority from this sign-in, in this call (SEC-058):
   * every older pass of K is refused, this one starts now.
   */
  async function newLogin(k: string, stopOthers: boolean): Promise<{ pid: string; iat: number }> {
    let iat = now();
    const pid = await newPassId(kKey, k);
    if (stopOthers) {
      iat = Math.max(iat, Number((await config.storage.get("notbefore:" + k)) ?? 0));
      await config.storage.put("notbefore:" + k, String(iat), lifetimeMs);
      passEnded({ k, allExcept: pid });
    }
    return { pid, iat };
  }

  /** sh: hex SHA-256 of the device's secret; k and rc (hex SHA-256 of the result code, until rcUntil) are added by the callback. */
  type WebLogin = { p: Provider; ret: string; sh: string; n: string; v?: string; so?: true; hk?: string; ru: string; until: number; k?: string; rc?: string; rcUntil?: number };
  const ID22 = /^[A-Za-z0-9_-]{22}$/;
  const hashHex = async (s: string) => hex(await sha256(utf8(s)));
  const sameHex = (a: string, b: string) => a.length === b.length && constantTimeEqual(utf8(a), utf8(b));

  /** 1.20 web sign-in, step 1. callbackPath is prefix + "/websignin/callback" (the handler knows the prefix); the callback is publicOrigin + callbackPath. */
  async function webSignInStart(input: { provider?: unknown; return?: unknown; secretHash?: unknown; stopOthers?: unknown; heldK?: unknown }, callbackPath: string) {
    const provider = input?.provider;
    if (!web || (provider !== "apple" && provider !== "google") || !web[provider]) return fail("provider_unknown");
    if (!returnAllowed(input.return, web.returns)) return fail("return_refused");
    if (typeof input.secretHash !== "string" || !/^[0-9a-f]{64}$/.test(input.secretHash)) return fail("bad_request");
    if (input.stopOthers !== undefined && typeof input.stopOthers !== "boolean") return fail("bad_request");
    if (input.heldK !== undefined && input.heldK !== null && (typeof input.heldK !== "string" || !isK(input.heldK.toLowerCase()))) return fail("bad_request");
    const callbackUrl = web.publicOrigin + callbackPath;
    const loginId = b64u(randomBytes(16));
    const state = b64u(randomBytes(16));
    const rec: WebLogin = {
      p: provider, ret: input.return, sh: input.secretHash, n: b64u(randomBytes(16)), ru: callbackUrl, until: now() + webLoginMs,
      ...(provider === "google" ? { v: b64u(randomBytes(32)) } : {}),
      ...(input.stopOthers === true ? { so: true as const } : {}),
      ...(typeof input.heldK === "string" ? { hk: input.heldK.toLowerCase() } : {}),
    };
    await config.storage.put("weblogin:" + loginId, JSON.stringify(rec), webLoginMs);
    await config.storage.put("wstate:" + state, loginId, webLoginMs);
    return { loginId, providerUrl: await providerUrl(provider, web, { state, nonce: rec.n, verifier: rec.v, redirectUri: callbackUrl }) };
  }

  /**
   * 1.20 web sign-in, step 3: the provider's GET. The state is spent by take. A valid state always ends in a redirect to the stored return:
   * a result code, or error=signin_cancelled / signin_failed (the record is spent). An unknown or used state: a plain page, no redirect.
   */
  async function webSignInCallback(query: { code?: unknown; state?: unknown; error?: unknown }): Promise<{ location: string } | { page: true }> {
    if (typeof query?.state !== "string" || !ID22.test(query.state)) return { page: true };
    const loginId = await config.storage.take("wstate:" + query.state);
    const raw = loginId ? await config.storage.take("weblogin:" + loginId) : undefined;
    const rec = raw ? (JSON.parse(raw) as WebLogin) : undefined;
    if (!loginId || !rec || rec.until <= now() || rec.k) return { page: true };
    // A failure says why from a fixed list (1.21): in the redirect for the device, and in the one log line for the operator.
    const failed = (reason: string) => {
      const r = REASONS.test(reason) ? reason : "internal";
      try { (config.log ?? defaultLog)(webFailureLine(r)); } catch { /* the product's own log failing never changes the answer */ }
      return { location: withParam(withParam(rec.ret, "error", "signin_failed"), "reason", r) };
    };
    if (query.error !== undefined) {
      if (query.error === "access_denied" || query.error === "user_cancelled_authorize") return { location: withParam(rec.ret, "error", "signin_cancelled") };
      return failed("provider_denied");
    }
    let k: string;
    try {
      if (typeof query.code !== "string") return failed("provider_denied");
      const idToken = await exchange!.idToken(rec.p, query.code, rec.ru, rec.v);
      // Only the subject leaves the check; Apple's claim is the SHA-256 of the nonce, as on the native sheet.
      k = await deriveK(rec.p, await tokens.subject(rec.p, idToken, audiencesFor(rec.p), rec.n));
    } catch (e) {
      const d = e instanceof LoginBillingError ? e.detail : undefined;
      return failed(d?.startsWith("exchange:") ? "exchange_failed:" + d.slice(9) : d ? "token_invalid:" + d : "internal");
    }
    const resultCode = b64u(randomBytes(16));
    await config.storage.put("weblogin:" + loginId, JSON.stringify({ ...rec, k, rc: await hashHex(resultCode), rcUntil: now() + resultMs }), resultMs);
    return { location: withParam(rec.ret, "result", resultCode) };
  }

  /** 1.20 web sign-in, step 5: the record is taken before any comparison, so every attempt spends it. */
  async function webSignInTake(input: { loginId?: unknown; secret?: unknown; resultCode?: unknown; replaces?: unknown }) {
    if (typeof input?.loginId !== "string" || !ID22.test(input.loginId)) return fail("login_gone");
    const raw = await config.storage.take("weblogin:" + input.loginId);
    const rec = raw ? (JSON.parse(raw) as WebLogin) : undefined;
    if (!rec?.k || !rec.rc || !rec.rcUntil || rec.rcUntil <= now()) return fail("login_gone");
    const secretOk = typeof input.secret === "string" && input.secret.length <= 512 && sameHex(await hashHex(input.secret), rec.sh);
    const codeOk = typeof input.resultCode === "string" && input.resultCode.length <= 512 && sameHex(await hashHex(input.resultCode), rec.rc);
    if (!secretOk || !codeOk) return fail("login_gone");
    // The 1.16 rule in the web way: a device that holds an account stops that account only; nothing is written for another one.
    if (rec.hk && rec.hk !== rec.k) return fail("account_mismatch");
    // The pass this device kept until now, whatever its account, exactly as signIn does (SEC-061; Mint's correction of 1.21): refused in this step, never failing the take.
    await refuseReplaced(input.replaces);
    const { entitlements } = await evaluate(rec.k, []);
    const { pid, iat } = await newLogin(rec.k, rec.so === true);
    const pass = await issue({ k: rec.k, kind: "signed", refs: [], pid, label: "", iat }, iat);
    noteK(rec.k, entitlements);
    return { pass, k: rec.k, entitlements };
  }

  /**
   * 1.21 per-caller limit: true when [caller] may make one more request on [path]. The caller (an address, from the handler) is never stored
   * as it is: the key is an HMAC under kKey, so no IP address is ever written.
   */
  async function allow(path: LimitedPath, caller: string, count = 1): Promise<boolean> {
    const l = { ...LIMITS[path], ...config.limits?.[path] };
    const tag = b64u((await hmacSha256(kKey, utf8("hit:" + path + ":" + callerKey(caller)))).slice(0, 16));
    const key = "hit:" + tag;
    // The library's own storages count a weight in one call; a product's storage is asked hit once per request (at most 20, one receipt chunk).
    if (count > 1 && config.storage.hitMany) return config.storage.hitMany(key, l.limit, l.windowSeconds * 1000, count);
    for (let i = 0; i < count; i++) if (!(await config.storage.hit(key, l.limit, l.windowSeconds * 1000))) return false;
    return true;
  }

  /** An exact origin: scheme://host[:port], lowercase host, default port dropped, no path (1.20). */
  function exactOrigin(a: unknown): a is string {
    if (typeof a !== "string" || a.length > 512) return false;
    try {
      const u = new URL(a);
      return (u.protocol === "https:" || u.protocol === "http:") && u.origin === a;
    } catch { return false; }
  }

  /** t (1.33): the proof's start, taken before it read the refusal records; the ticket counts from it. */
  type Proof = { k: string; pid: string; ent: Entitlement[]; refs: Ref[]; iat: number; aud: string; n: string; tf?: string; t?: number };

  /**
   * 1.20 proof to a user's own server, step 1: keeps what check answers for this pass now, with the audience the app is connecting to.
   * A handoff pass never proved its account, so it may not prove one to a server (Mint's ruling).
   */
  async function proveStart(token: string, input: { audience?: unknown; nonce?: unknown; ticketFor?: unknown }) {
    const t0 = now();
    const body = await openValid(token);
    if (body.kind === "handoff") return fail("not_store_device");
    if (!(await allow("prove/start", body.pid))) fail("rate_limited");
    if (!exactOrigin(input?.audience)) return fail("bad_request");
    if (typeof input.nonce !== "string" || input.nonce.length < 8 || input.nonce.length > 256) return fail("bad_request");
    if (input.ticketFor !== undefined && (typeof input.ticketFor !== "string" || utf8(input.ticketFor).length > 64)) return fail("bad_request");
    const c = await check(token);
    const code = b64u(randomBytes(16));
    const proof: Proof = { k: c.k, pid: c.pid, ent: c.entitlements, refs: c.refs, iat: body.iat, aud: input.audience, n: input.nonce, t: t0, ...(typeof input.ticketFor === "string" ? { tf: input.ticketFor } : {}) };
    await config.storage.put("proof:" + code, JSON.stringify(proof), proofMs);
    return { code, ...(c.renewedPass ? { renewedPass: c.renewedPass } : {}) };
  }

  /** 1.20 proof, step 4 (the user's server, anonymous): the code is taken before the comparison, so a wrong audience or nonce has spent it. */
  async function proveTake(input: { code?: unknown; audience?: unknown; nonce?: unknown }) {
    if (typeof input?.code !== "string" || !ID22.test(input.code)) return fail("proof_gone");
    const raw = await config.storage.take("proof:" + input.code);
    const p = raw ? (JSON.parse(raw) as Proof) : undefined;
    if (!p || p.aud !== input.audience || p.n !== input.nonce) return fail("proof_gone");
    // A proof written before 1.33 has no t: the earliest its start can have been.
    const ticket = p.tf !== undefined ? await tickets.seal({ k: p.k, pid: p.pid, iat: p.iat, refs: p.refs, value: p.tf, t: p.t ?? now() - proofMs }) : undefined;
    return { k: p.k, passId: p.pid, entitlements: p.ent, ...(ticket ? { ticket } : {}) };
  }

  /** 1.20 ticket: its one power. Ended with its login (refused pass id, notBefore after its start) or after ticketDays; else asks as check does. */
  async function ticketCheck(input: { ticket?: unknown }) {
    const t = await tickets.open(input?.ticket as string);
    if (await config.storage.get("refused:" + t.pid)) return fail("ticket_ended");
    const notBefore = await config.storage.get("notbefore:" + t.k);
    if ((notBefore && t.iat < Number(notBefore)) || now() - t.t > ticketMs - HOUR_MS) return fail("ticket_ended");
    const { entitlements } = await evaluate(t.k, t.refs);
    return { entitlements, value: t.value };
  }

  async function signIn(input: { provider: Provider; idToken?: string; authCode?: string; nonce?: string; receipts?: Receipt[]; deviceLabel?: string; stopOthers?: boolean; replaces?: string; heldK?: string }) {
    // Only the subject leaves the sign-in check; it is used for K and then goes out of scope.
    const k = await deriveK(input.provider, await subjectOf(input));
    // A device that holds an account stops that account only (contract 1.16): another account on the sheet is refused before any write.
    // heldK comes from the client: a wrong one can only refuse the caller's own sign-in.
    if (input.heldK !== undefined && input.heldK !== null && (typeof input.heldK !== "string" || input.heldK.toLowerCase() !== k)) fail("account_mismatch");
    await refuseReplaced(input.replaces);
    const { refs, credited, receiptResults } = await readReceipts(k, input.receipts, []);
    const { entitlements, kept } = await evaluate(k, refs);
    const { pid, iat } = await newLogin(k, input.stopOthers === true);
    const pass = await issue({ k, kind: "store", refs: kept, pid, label: cleanLabel(input.deviceLabel), iat }, iat);
    noteK(k, entitlements);
    return { pass, k, purchaseMark: k, entitlements, credited, receiptResults };
  }

  async function attachReceipt(token: string, receipts: Receipt[]) {
    const t0 = now();
    const body = await openStore(token);
    if (Array.isArray(receipts) && receipts.length && receipts.length <= MAX_RECEIPTS && !(await allow("receipt", body.pid, receipts.length))) fail("rate_limited");
    const { refs, credited, receiptResults } = await readReceipts(body.k, receipts, body.refs);
    const { entitlements, kept } = await evaluate(body.k, refs);
    const pass = await issue({ k: body.k, kind: body.kind, refs: kept, pid: body.pid, label: body.label, iat: body.iat }, t0);
    noteK(body.k, entitlements);
    return { pass, entitlements, credited, receiptResults };
  }

  // 1.22 (F1): slots of the 1.20 flow (a starter's account in sk) and their codes are budget kinds of their own (sslot, scode).
  const slotKey = (id: string, signed: boolean) => (signed ? "sslot:" : "slot:") + id;
  const codeKey = (code: string, signed: boolean) => (signed ? "scode:" : "code:") + code;
  const codeSlot = async (code: string) => (await config.storage.get(codeKey(code, true))) ?? (await config.storage.get(codeKey(code, false)));

  async function readSlot(slotId: unknown): Promise<Slot | undefined> {
    if (typeof slotId !== "string" || !/^[A-Za-z0-9_-]{22}$/.test(slotId)) return undefined;
    const raw = (await config.storage.get(slotKey(slotId, true))) ?? (await config.storage.get(slotKey(slotId, false)));
    if (!raw) return undefined;
    const slot = JSON.parse(raw) as Slot;
    return slot.until > now() ? slot : undefined;
  }

  const writeSlot = (slotId: string, slot: Slot) => config.storage.put(slotKey(slotId, !!slot.sk), JSON.stringify(slot), Math.max(1, slot.until - now()));
  async function dropSlot(slotId: string, slot: Slot) {
    await config.storage.delete(slotKey(slotId, !!slot.sk));
    await config.storage.delete(codeKey(slot.code, !!slot.sk));
  }

  /**
   * 1.20: with a pass, a signed device starts a handoff for its own account (the slot records K and pass id).
   * Without one: the old flow while oldHandoff is on. A handoff pass never proved its account: not_store_device.
   */
  async function handoffStart(input: { deviceLabel?: string; payload?: string; tag?: string }, token?: string, caller?: string) {
    let starter: PassBody | undefined;
    let refused: unknown;
    if (token !== undefined) starter = await openValid(token).catch((e) => { refused = e; return undefined; });
    if (!starter) {
      // 1.22 (F1): anonymous unless a valid pass opened here; a header the route does not read, or a pass that does not open, never lifts the limit.
      if (caller !== undefined && !(await allow("handoff/start", caller))) fail("rate_limited");
      if (refused !== undefined) throw refused;
      if (!oldHandoff) fail("pass_invalid");
    } else {
      if (starter.kind === "handoff") fail("not_store_device");
      if (starter.kind !== "signed") fail("bad_request");
      if (!(await allow("handoff/start:signed", starter.pid))) fail("rate_limited");
    }
    const sp = bound(input);
    const slotId = b64u(randomBytes(16));
    const takeSecret = b64u(randomBytes(16));
    let code = shortCode();
    for (let i = 0; i < 5 && (await codeSlot(code)); i++) code = shortCode();
    const checkNumber = String(randomBelow(100)).padStart(2, "0");
    const until = now() + handoffMs;
    await writeSlot(slotId, { label: cleanLabel(input?.deviceLabel), check: checkNumber, take: hex(await sha256(utf8(takeSecret))), code, state: "open", tries: 0, until, ...(sp ? { sp } : {}), ...(starter ? { sk: starter.k, spid: starter.pid } : {}) });
    await config.storage.put(codeKey(code, !!starter), slotId, handoffMs);
    return { slotId, qrPayload: "lbq1:" + slotId, shortCode: code.slice(0, 4) + "-" + code.slice(4), takeSecret, checkNumber, expiresAt: new Date(until).toISOString() };
  }

  /** A store pass with a live entitlement (or exempt K). */
  async function entitledStoreDevice(token: string): Promise<Checked & { iat: number }> {
    const { iat } = await openStore(token);
    const c = await check(token);
    if (!c.entitlements.length) fail("no_entitlement");
    return { ...c, iat };
  }

  async function handoffApprove(token: string, input: { slotId?: string; shortCode?: string }) {
    await openStore(token);
    const c = await check(token);
    let slotId = input?.slotId;
    if (slotId === undefined && typeof input?.shortCode === "string") {
      if (!(await allow("handoff/approve:code", c.pid))) fail("rate_limited");
      slotId = await codeSlot(normalizeShortCode(input.shortCode));
      if (!slotId) fail("slot_gone");
    }
    const slot = await readSlot(slotId);
    if (!slot || slot.state === "ready" || (!slot.sk && !oldHandoff)) return fail("slot_gone");
    if (slot.sk) {
      // The account rule (1.20): an approval counts only for the same account; nothing is written or shown for another one.
      if (slot.sk !== c.k) return fail("account_mismatch");
      // Already entitled (exempt, billing off): nothing to hand over. An outcome, never an error.
      if ((await evaluate(slot.sk, [])).entitlements.length) return { outcome: "not_needed" as const, ...(c.renewedPass ? { renewedPass: c.renewedPass } : {}) };
    }
    if (!c.entitlements.length) fail("no_entitlement");
    await writeSlot(slotId!, { ...slot, state: "seen", seenBy: c.pid });
    return { slotId: slotId!, deviceLabel: slot.label, checkNumber: slot.check, ...(slot.sp ?? {}), ...(c.renewedPass ? { renewedPass: c.renewedPass } : {}) };
  }

  async function handoffConfirm(token: string, input: { slotId?: string; payload?: string; tag?: string }) {
    const ap = bound(input);
    const t0 = now();
    const c = await entitledStoreDevice(token);
    const slot = await readSlot(input?.slotId);
    // The account rule again at confirm (1.20), before anything else is said about the slot.
    if (slot?.sk && slot.sk !== c.k) return fail("account_mismatch");
    if (!slot || slot.state !== "seen" || slot.seenBy !== c.pid || (!slot.sk && !oldHandoff)) return fail("slot_gone");
    if (slot.sk) {
      // The starter's own pass is re-issued at take with these contracts; no pass is minted here (1.20).
      await writeSlot(input.slotId!, { ...slot, state: "ready", refs: c.refs, ...(ap ? { ap } : {}) });
      return { issuedPassId: slot.spid!, ...(c.renewedPass ? { renewedPass: c.renewedPass } : {}) };
    }
    const pid = await newPassId(kKey, c.k);
    // The slot's take reads no records: the pass counts from this confirm (1.33).
    const pass = await issue({ k: c.k, kind: "handoff", refs: c.refs, pid, label: slot.label, iat: c.iat }, t0);
    await writeSlot(input.slotId!, { ...slot, state: "ready", pass, ...(ap ? { ap } : {}) });
    return { issuedPassId: pid, ...(c.renewedPass ? { renewedPass: c.renewedPass } : {}) };
  }

  /**
   * A checked slot taken with the cookie carrier (contract 1.17 N1): the first ready answer carries the approver's payload and tag and no pass,
   * and the slot is held (its end unchanged). accept true then hands the pass (the cookie is set) and drops the slot; accept false drops it.
   * accept true on a slot never answered as held is refused. Bearer takes and unchecked slots ignore accept.
   */
  async function handoffTake(input: { slotId?: string; takeSecret?: string; carrier?: string; accept?: boolean }, token?: string): Promise<{ status: "pending" } | { status: "dropped" } | ({ status: "ready"; pass?: string } & Partial<Bound>)> {
    const t0 = now();
    const slot = await readSlot(input?.slotId);
    if (!slot || typeof input.takeSecret !== "string") return fail("slot_gone");
    // 1.20: only the starter's own pass takes its slot.
    let starter: PassBody | undefined;
    if (slot.sk) {
      if (token === undefined) return fail("pass_invalid");
      starter = await openValid(token);
      if (starter.pid !== slot.spid || starter.k !== slot.sk) return fail("slot_gone");
    }
    let secret: Uint8Array;
    try { secret = fromB64u(input.takeSecret); } catch { secret = new Uint8Array(); }
    const ok = constantTimeEqual(utf8(hex(await sha256(utf8(input.takeSecret)))), utf8(slot.take)) && secret.length === 16;
    if (!ok) {
      const tries = slot.tries + 1;
      if (tries >= MAX_TAKE_TRIES) await dropSlot(input.slotId!, slot);
      else await writeSlot(input.slotId!, { ...slot, tries });
      return fail("slot_gone");
    }
    if (slot.state !== "ready" || (!slot.pass && !slot.refs)) return { status: "pending" };
    if (starter) {
      const taken = await config.storage.take(slotKey(input.slotId!, true));
      const ready = taken ? (JSON.parse(taken) as Slot) : undefined;
      if (!ready || ready.state !== "ready" || !ready.refs) return fail("slot_gone");
      await config.storage.delete(codeKey(ready.code, true));
      const mine = starter.refs;
      const refs = [...mine, ...ready.refs.filter((r) => !mine.some((m) => m.store === r.store && m.id === r.id))];
      // The same login, now with the phone's contracts: same pass id, login start and label (1.20).
      // This take read the starter's records itself (openValid above), after t0 (1.33).
      const pass = await issue({ k: starter.k, kind: "signed", refs, pid: starter.pid, label: starter.label, iat: starter.iat }, t0);
      return { status: "ready", pass, ...(ready.ap ?? {}) };
    }
    if (slot.sp && input.carrier === "cookie") {
      if (input.accept === false) { await dropSlot(input.slotId!, slot); return { status: "dropped" }; }
      if (input.accept !== true) {
        if (!slot.held) await writeSlot(input.slotId!, { ...slot, held: true });
        return { status: "ready", ...(slot.ap ?? {}) };
      }
      if (!slot.held) return fail("bad_request"); // the cookie only ever follows the answer that carried the tag
    }
    // The pickup is one use: of two parallel takes exactly one gets the pass (the slot read above may already be gone).
    const taken = await config.storage.take(slotKey(input.slotId!, false));
    const ready = taken ? (JSON.parse(taken) as Slot) : undefined;
    if (!ready || ready.state !== "ready" || !ready.pass) return fail("slot_gone");
    await config.storage.delete(codeKey(ready.code, false));
    return { status: "ready", pass: ready.pass, ...(ready.ap ?? {}) };
  }

  async function refuse(token: string, passId: string) {
    const body = await openStore(token);
    if (typeof passId !== "string" || !(await passIdBelongsTo(kKey, body.k, passId))) fail("bad_request");
    await config.storage.put("refused:" + passId, "1", lifetimeMs);
    passEnded({ k: body.k, passId });
    return { ok: true as const };
  }

  async function signOut(token: string) {
    const body = await openValid(token);
    await config.storage.put("refused:" + body.pid, "1", lifetimeMs);
    passEnded({ k: body.k, passId: body.pid });
    return { ok: true as const };
  }

  /**
   * 1.32: ends every login of the pass's K, the caller's included, for a product's account deletion; not on the wire, no client call.
   * The stop-all-others record of K, after the caller's own start and after this millisecond, so a login begun in this same millisecond, the caller's
   * or another device's, dies too (0.21.3: now() alone let another device's login of this millisecond stand). It is never lowered: a valid caller
   * started at or after any kept notBefore, so its start + 1 is above it. Nothing is issued or renewed. (stop-all-others keeps notBefore = its own
   * new pass's start, which must stand.)
   */
  async function endAllLogins(token: string) {
    const body = await openValid(token);
    await config.storage.put("notbefore:" + body.k, String(Math.max(now() + 1, body.iat + 1)), lifetimeMs);
    passEnded({ k: body.k, all: true });
    return { ok: true as const };
  }

  return {
    allow,
    webSignInStart,
    webSignInCallback,
    webSignInTake,
    proveStart,
    proveTake,
    ticketCheck,
    signInNonce,
    signIn,
    attachReceipt,
    check,
    handoffStart,
    handoffApprove,
    handoffConfirm,
    handoffTake,
    refuse,
    signOut,
    endAllLogins,
    deriveK,
    known: (k: string) => answers.known(k),
    onNone: (callback: (k: string) => void) => { noneListeners.push(callback); },
    /** Called when the server part ends a login (refuse, signOut, a replaced pass, stopOthers, endAllLogins); not for a pass that simply expires (contract 1.19). */
    onPassEnded: (callback: (event: PassEnded) => void) => { endedListeners.push(callback); },
    passLifetimeSeconds: lifetimeMs / 1000,
  };
}

export type LoginBilling = ReturnType<typeof createLoginBilling>;
export type { Answer };
