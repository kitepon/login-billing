import { Answers } from "./answers.js";
import { constantTimeEqual, fromB64u, hex, keyBytes, randomBytes, sha256, b64u, utf8 } from "./crypto.js";
import { fail, LoginBillingError } from "./errors.js";
import { IdTokens } from "./idtoken.js";
import { subjectFromGoogleCode, type GoogleCodeConfig } from "./googlecode.js";
import { deriveKWith, type Provider } from "./k.js";
import { newPassId, PassCodec, passIdBelongsTo, type Kind, type PassBody, type PassKeys, type Ref, type Store } from "./pass.js";
import type { Storage } from "./storage.js";
import { AppleStore, type AppleStoreConfig } from "./stores/apple.js";
import { GoogleStore, type GoogleStoreConfig } from "./stores/google.js";
import type { Answer, StoreClient } from "./stores/types.js";

export type Product = { productId: string; store: Store; kind: Kind };
export type Receipt = { store: "apple"; transactionId: string } | { store: "google"; productId: string; purchaseToken: string };
export type Entitlement = { productId: string; kind: "subscription" | "one_time"; store: Store | "exempt"; expiresAt?: string };
export type Credited = { purchaseId: string; productId: string; quantity: number };

export type LoginBillingConfig = {
  /** Accepted id-token audiences: Apple bundle ids, Google client ids. */
  signIn: { apple?: string[]; google?: string[]; /** Google id-only route (serverAuthCode exchange). Off when absent. */ googleCode?: GoogleCodeConfig };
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
  storage: Storage;
  /** Consumables only. Must be safe to call twice with the same purchaseId. */
  credit?: (k: string, item: Credited) => Promise<void>;
  fetch?: typeof fetch;
  now?: () => number;
};

export type Checked = { k: string; pid: string; label: string; refs: Ref[]; entitlements: Entitlement[]; renewedPass?: string };

type Slot = { label: string; check: string; take: string; code: string; state: "open" | "seen" | "ready"; seenBy?: string; pass?: string; tries: number; until: number };

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const MAX_TAKE_TRIES = 5;
const MAX_CODE_MISSES = 5;

const cleanLabel = (v: unknown) => (typeof v === "string" ? v.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, 64) : "");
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

export function createLoginBilling(config: LoginBillingConfig) {
  const now = config.now ?? Date.now;
  const fetchFn = config.fetch ?? ((...a: Parameters<typeof fetch>) => fetch(...a));
  const kKey = keyBytes(config.kKey);
  if (kKey.length < 32) throw new Error("kKey must be at least 32 bytes");
  const codec = new PassCodec(config.passKeys);
  const tokens = new IdTokens(fetchFn, now);
  const lifetimeMs = (config.passLifetimeDays ?? 14) * 86_400_000;
  const renewMs = (config.renewAfterHours ?? 24) * 3_600_000;
  const handoffMs = (config.handoffMinutes ?? 5) * 60_000;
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
  const codeMisses = new Map<string, { n: number; until: number }>();

  const product = (store: Store, productId: unknown) => config.products.find((p) => p.store === store && p.productId === productId);
  const deriveK = (provider: Provider, subject: string) => deriveKWith(kKey, provider, subject);

  async function issue(body: Omit<PassBody, "iat" | "ren"> & { iat?: number }): Promise<string> {
    const t = Math.floor(now() / 1000);
    return codec.seal({ ...body, iat: body.iat ?? t, ren: t });
  }

  /** Opens the pass and applies refusal and lifetime; does not ask any store. */
  async function openValid(token: string): Promise<PassBody> {
    const body = await codec.open(token);
    if (await config.storage.get("refused:" + body.pid)) fail("pass_refused");
    const notBefore = await config.storage.get("notbefore:" + body.k);
    if (notBefore && body.iat < Number(notBefore)) fail("pass_refused");
    if (now() - body.ren * 1000 > lifetimeMs) fail("pass_expired");
    return body;
  }

  async function entitlementsOf(k: string, refs: Ref[]): Promise<Entitlement[]> {
    if (billingOff || exempt.has(k)) return exemptEntitlements;
    const out = new Map<string, Entitlement>();
    for (const ref of refs) {
      const client = stores[ref.store];
      if (!client) continue;
      const a = await answers.ask(client, ref);
      if (a !== "unknown" && (!a.alive || (a.mark && a.mark !== k))) continue;
      const e: Entitlement = { productId: ref.productId, kind: ref.kind, store: ref.store, ...(a !== "unknown" && a.expiresAt ? { expiresAt: a.expiresAt } : {}) };
      const prev = out.get(ref.productId);
      if (!prev || (prev.expiresAt && (!e.expiresAt || e.expiresAt > prev.expiresAt))) out.set(ref.productId, e);
    }
    return [...out.values()];
  }

  function noteK(k: string, entitlements: Entitlement[]) {
    answers.setK(k, entitlements.length ? "active" : "none");
    if (entitlements.length) return;
    for (const listener of noneListeners) {
      try { listener(k); } catch { /* a listener's failure is the product's; it never breaks the request */ }
    }
  }

  async function check(token: string): Promise<Checked> {
    const body = await openValid(token);
    const entitlements = await entitlementsOf(body.k, body.refs);
    noteK(body.k, entitlements);
    const renewedPass = now() - body.ren * 1000 > renewMs ? await issue({ k: body.k, refs: body.refs, pid: body.pid, label: body.label, iat: body.iat }) : undefined;
    return { k: body.k, pid: body.pid, label: body.label, refs: body.refs, entitlements, ...(renewedPass ? { renewedPass } : {}) };
  }

  async function credit(k: string, item: Credited) {
    if (!config.credit) fail("receipt_invalid");
    await config.credit!(k, item);
  }

  /** Learns which contract a receipt names, asks the store, checks the mark; acknowledges / consumes at Google. */
  async function readReceipt(k: string, receipt: Receipt): Promise<{ ref?: Ref; credited?: Credited }> {
    if (!receipt || typeof receipt !== "object") return fail("bad_request");
    if (receipt.store === "apple") {
      const apple = stores.apple as AppleStore | undefined;
      if (!apple || typeof receipt.transactionId !== "string") return fail("receipt_invalid");
      const { tx, sandbox } = await apple.transaction(receipt.transactionId).catch(rethrowUnreachable);
      const p = product("apple", tx.productId);
      if (!p || !tx.originalTransactionId || !tx.transactionId) return fail("receipt_invalid");
      if (tx.appAccountToken && tx.appAccountToken.toLowerCase() !== k) return fail("receipt_other_account");
      if (p.kind === "consumable") {
        if (tx.revocationDate) return fail("receipt_invalid");
        const item = { purchaseId: "apple:" + tx.transactionId, productId: p.productId, quantity: tx.quantity ?? 1 };
        await credit(k, item);
        return { credited: item };
      }
      const ref: Ref = { store: "apple", kind: p.kind, id: tx.originalTransactionId, productId: p.productId, ...(sandbox ? { sandbox: true as const } : {}) };
      const a = await apple.ask(ref).catch(rethrowUnreachable);
      if (a.mark && a.mark !== k) return fail("receipt_other_account");
      answers.remember(ref, a);
      return a.alive ? { ref } : {};
    }
    if (receipt.store === "google") {
      const google = stores.google as GoogleStore | undefined;
      const p = product("google", receipt.productId);
      if (!google || !p || typeof receipt.purchaseToken !== "string" || !receipt.purchaseToken || receipt.purchaseToken.length > 4096) return fail("receipt_invalid");
      const token = receipt.purchaseToken;
      if (p.kind === "subscription") {
        const sub = await google.subscription(token).catch(rethrowUnreachable);
        if (!sub || !sub.lineItems?.some((l) => l.productId === p.productId)) return fail("receipt_invalid");
        const a = GoogleStore.subscriptionAnswer(p.productId, sub, now());
        if (a.mark && a.mark !== k) return fail("receipt_other_account");
        if (a.alive && sub.acknowledgementState === "ACKNOWLEDGEMENT_STATE_PENDING") await google.acknowledge("subscription", p.productId, token).catch(rethrowUnreachable);
        const ref: Ref = { store: "google", kind: "subscription", id: token, productId: p.productId };
        answers.remember(ref, a);
        return a.alive ? { ref } : {};
      }
      const purchase = await google.product(p.productId, token).catch(rethrowUnreachable);
      if (!purchase) return fail("receipt_invalid");
      const a = GoogleStore.productAnswer(p.productId, purchase);
      if (a.mark && a.mark !== k) return fail("receipt_other_account");
      if (!a.alive) return p.kind === "consumable" ? fail("receipt_invalid") : {};
      if (p.kind === "consumable") {
        const item = { purchaseId: "google:" + (purchase.orderId ?? hex(await sha256(utf8(token))).slice(0, 32)), productId: p.productId, quantity: purchase.quantity ?? 1 };
        await credit(k, item);
        if (purchase.consumptionState !== 1) await google.consume(p.productId, token).catch(rethrowUnreachable);
        return { credited: item };
      }
      if (purchase.acknowledgementState === 0) await google.acknowledge("one_time", p.productId, token).catch(rethrowUnreachable);
      const ref: Ref = { store: "google", kind: "one_time", id: token, productId: p.productId };
      answers.remember(ref, a);
      return { ref };
    }
    return fail("receipt_invalid");
  }

  async function readReceipts(k: string, receipts: unknown, refs: Ref[]) {
    if (receipts !== undefined && !Array.isArray(receipts)) fail("bad_request");
    const list = (receipts ?? []) as Receipt[];
    if (list.length > 20) fail("bad_request");
    const credited: Credited[] = [];
    const merged = [...refs];
    if (billingOff) return { refs: merged, credited };
    for (const r of list) {
      const got = await readReceipt(k, r);
      if (got.credited) credited.push(got.credited);
      if (got.ref && !merged.some((x) => x.store === got.ref!.store && x.id === got.ref!.id && x.productId === got.ref!.productId)) merged.push(got.ref);
    }
    return { refs: merged, credited };
  }

  async function subjectOf(input: { provider: Provider; idToken?: string; authCode?: string; nonce?: string }): Promise<string> {
    if (input?.provider === "google" && input.authCode !== undefined) {
      if (!config.signIn.googleCode) return fail("signin_invalid");
      return subjectFromGoogleCode(config.signIn.googleCode, input.authCode, tokens, fetchFn);
    }
    const audiences = input && (input.provider === "apple" || input.provider === "google") ? config.signIn[input.provider] : undefined;
    if (!audiences?.length || typeof input.idToken !== "string") return fail("signin_invalid");
    return tokens.subject(input.provider, input.idToken, audiences, typeof input.nonce === "string" ? input.nonce : undefined);
  }

  async function signIn(input: { provider: Provider; idToken?: string; authCode?: string; nonce?: string; receipts?: Receipt[]; deviceLabel?: string }) {
    // Only the subject leaves the sign-in check; it is used for K and then goes out of scope.
    const k = await deriveK(input.provider, await subjectOf(input));
    const { refs, credited } = await readReceipts(k, input.receipts, []);
    const pass = await issue({ k, refs, pid: await newPassId(kKey, k), label: cleanLabel(input.deviceLabel) });
    const entitlements = await entitlementsOf(k, refs);
    noteK(k, entitlements);
    return { pass, k, purchaseMark: k, entitlements, credited };
  }

  async function attachReceipt(token: string, receipts: Receipt[]) {
    const body = await openValid(token);
    const { refs, credited } = await readReceipts(body.k, receipts, body.refs);
    const pass = await issue({ k: body.k, refs, pid: body.pid, label: body.label, iat: body.iat });
    const entitlements = await entitlementsOf(body.k, refs);
    noteK(body.k, entitlements);
    return { pass, entitlements, credited };
  }

  const slotKey = (id: string) => "slot:" + id;
  const codeKey = (code: string) => "code:" + code;

  async function readSlot(slotId: unknown): Promise<Slot | undefined> {
    if (typeof slotId !== "string" || !/^[A-Za-z0-9_-]{22}$/.test(slotId)) return undefined;
    const raw = await config.storage.get(slotKey(slotId));
    if (!raw) return undefined;
    const slot = JSON.parse(raw) as Slot;
    return slot.until > now() ? slot : undefined;
  }

  const writeSlot = (slotId: string, slot: Slot) => config.storage.put(slotKey(slotId), JSON.stringify(slot), Math.max(1, slot.until - now()));
  async function dropSlot(slotId: string, slot: Slot) {
    await config.storage.delete(slotKey(slotId));
    await config.storage.delete(codeKey(slot.code));
  }

  async function handoffStart(input: { deviceLabel?: string }) {
    const slotId = b64u(randomBytes(16));
    const takeSecret = b64u(randomBytes(16));
    let code = shortCode();
    for (let i = 0; i < 5 && (await config.storage.get(codeKey(code))); i++) code = shortCode();
    const checkNumber = String(randomBelow(100)).padStart(2, "0");
    const until = now() + handoffMs;
    await writeSlot(slotId, { label: cleanLabel(input?.deviceLabel), check: checkNumber, take: hex(await sha256(utf8(takeSecret))), code, state: "open", tries: 0, until });
    await config.storage.put(codeKey(code), slotId, handoffMs);
    return { slotId, qrPayload: "lbq1:" + slotId, shortCode: code.slice(0, 4) + "-" + code.slice(4), takeSecret, checkNumber, expiresAt: new Date(until).toISOString() };
  }

  async function entitledStoreDevice(token: string): Promise<Checked> {
    const c = await check(token);
    if (!c.entitlements.length) fail("no_entitlement");
    return c;
  }

  async function handoffApprove(token: string, input: { slotId?: string; shortCode?: string }) {
    const c = await entitledStoreDevice(token);
    let slotId = input?.slotId;
    if (slotId === undefined && typeof input?.shortCode === "string") {
      const misses = codeMisses.get(c.pid);
      if (misses && misses.until > now() && misses.n >= MAX_CODE_MISSES) fail("rate_limited");
      slotId = await config.storage.get(codeKey(normalizeShortCode(input.shortCode)));
      if (!slotId) {
        const m = misses && misses.until > now() ? misses : { n: 0, until: now() + handoffMs };
        m.n++;
        codeMisses.set(c.pid, m);
        if (codeMisses.size > 100_000) codeMisses.delete(codeMisses.keys().next().value!);
        fail("slot_gone");
      }
    }
    const slot = await readSlot(slotId);
    if (!slot || slot.state === "ready") return fail("slot_gone");
    await writeSlot(slotId!, { ...slot, state: "seen", seenBy: c.pid });
    return { slotId: slotId!, deviceLabel: slot.label, checkNumber: slot.check, ...(c.renewedPass ? { renewedPass: c.renewedPass } : {}) };
  }

  async function handoffConfirm(token: string, input: { slotId?: string }) {
    const c = await entitledStoreDevice(token);
    const slot = await readSlot(input?.slotId);
    if (!slot || slot.state !== "seen" || slot.seenBy !== c.pid) return fail("slot_gone");
    const pid = await newPassId(kKey, c.k);
    const pass = await issue({ k: c.k, refs: c.refs, pid, label: slot.label });
    await writeSlot(input.slotId!, { ...slot, state: "ready", pass });
    return { issuedPassId: pid, ...(c.renewedPass ? { renewedPass: c.renewedPass } : {}) };
  }

  async function handoffTake(input: { slotId?: string; takeSecret?: string }): Promise<{ status: "pending" } | { status: "ready"; pass: string }> {
    const slot = await readSlot(input?.slotId);
    if (!slot || typeof input.takeSecret !== "string") return fail("slot_gone");
    let secret: Uint8Array;
    try { secret = fromB64u(input.takeSecret); } catch { secret = new Uint8Array(); }
    const ok = constantTimeEqual(utf8(hex(await sha256(utf8(input.takeSecret)))), utf8(slot.take)) && secret.length === 16;
    if (!ok) {
      const tries = slot.tries + 1;
      if (tries >= MAX_TAKE_TRIES) await dropSlot(input.slotId!, slot);
      else await writeSlot(input.slotId!, { ...slot, tries });
      return fail("slot_gone");
    }
    if (slot.state !== "ready" || !slot.pass) return { status: "pending" };
    await dropSlot(input.slotId!, slot);
    return { status: "ready", pass: slot.pass };
  }

  async function refuse(token: string, passId: string) {
    const body = await openValid(token);
    if (typeof passId !== "string" || !(await passIdBelongsTo(kKey, body.k, passId))) fail("bad_request");
    await config.storage.put("refused:" + passId, "1", lifetimeMs);
    return { ok: true as const };
  }

  /** Lost or stolen device: refuses every pass of this K whose login started before now; the caller's own pass is re-issued and survives. */
  async function stopAllOthers(token: string) {
    const body = await openValid(token);
    const t = Math.floor(now() / 1000);
    const previous = Number((await config.storage.get("notbefore:" + body.k)) ?? 0);
    await config.storage.put("notbefore:" + body.k, String(Math.max(t, previous)), lifetimeMs);
    const pass = await issue({ k: body.k, refs: body.refs, pid: body.pid, label: body.label, iat: Math.max(t, previous) });
    return { ok: true as const, pass };
  }

  async function signOut(token: string) {
    const body = await openValid(token);
    await config.storage.put("refused:" + body.pid, "1", lifetimeMs);
    return { ok: true as const };
  }

  return {
    signIn,
    attachReceipt,
    check,
    handoffStart,
    handoffApprove,
    handoffConfirm,
    handoffTake,
    refuse,
    signOut,
    stopAllOthers,
    deriveK,
    known: (k: string) => answers.known(k),
    onNone: (callback: (k: string) => void) => { noneListeners.push(callback); },
    passLifetimeSeconds: lifetimeMs / 1000,
  };
}

export type LoginBilling = ReturnType<typeof createLoginBilling>;

function rethrowUnreachable(error: unknown): never {
  if (error instanceof LoginBillingError) throw error;
  // Store unreachable while reading a new receipt: the client retries (refresh); nothing is guessed.
  throw new LoginBillingError("internal");
}

export type { Answer };
