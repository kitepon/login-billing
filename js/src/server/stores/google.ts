import { rs256Signer, signJwt, type JwtSigner } from "../crypto.js";
import type { Ref } from "../pass.js";
import { StoreUnreachable, type Answer, type StoreClient } from "./types.js";

export type GoogleStoreConfig = {
  packageName: string;
  /** Service account JSON fields (least privilege: Android Publisher, financial data not required). */
  serviceAccount: { client_email: string; private_key: string; token_uri?: string };
};

const SCOPE = "https://www.googleapis.com/auth/androidpublisher";
const API = "https://androidpublisher.googleapis.com/androidpublisher/v3/applications/";

export type PlaySubscription = {
  subscriptionState?: string;
  acknowledgementState?: string;
  lineItems?: { productId?: string; expiryTime?: string }[];
  externalAccountIdentifiers?: { obfuscatedExternalAccountId?: string };
};
/**
 * 1.34 (N03): purchases.productsv2 (ProductPurchaseV2). Each line item states its product ("The purchased product ID"), which the v1
 * answer may leave out; the product of a purchase is the one stated here, never the one the device names.
 */
export type PlayLine = { productId?: string; productOfferDetails?: { quantity?: number; consumptionState?: string } };
export type PlayProduct = {
  productLineItem?: PlayLine[];
  purchaseStateContext?: { purchaseState?: string };
  acknowledgementState?: string;
  obfuscatedExternalAccountId?: string;
  orderId?: string;
};

const ALIVE = new Set(["SUBSCRIPTION_STATE_ACTIVE", "SUBSCRIPTION_STATE_IN_GRACE_PERIOD"]);

export class GoogleStore implements StoreClient {
  private signer?: Promise<JwtSigner>;
  private token?: { value: string; until: number };

  constructor(private readonly config: GoogleStoreConfig, private readonly fetchFn: typeof fetch, private readonly now: () => number) {}

  private async bearer(): Promise<string> {
    if (this.token && this.token.until > this.now()) return this.token.value;
    const sa = this.config.serviceAccount;
    this.signer ??= rs256Signer(sa.private_key);
    const uri = sa.token_uri ?? "https://oauth2.googleapis.com/token";
    const iat = Math.floor(this.now() / 1000);
    const assertion = await signJwt({ alg: "RS256", typ: "JWT" }, { iss: sa.client_email, scope: SCOPE, aud: uri, iat, exp: iat + 3600 }, await this.signer);
    let res: Response;
    try {
      res = await this.fetchFn(uri, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "grant_type=" + encodeURIComponent("urn:ietf:params:oauth:grant-type:jwt-bearer") + "&assertion=" + assertion, signal: AbortSignal.timeout(15_000) });
    } catch { throw new StoreUnreachable(); }
    const body = (await res.json().catch(() => ({}))) as { access_token?: string; expires_in?: number };
    if (!res.ok || typeof body.access_token !== "string") throw new StoreUnreachable();
    this.token = { value: body.access_token, until: this.now() + Math.max(60, (body.expires_in ?? 3600) - 60) * 1000 };
    return body.access_token;
  }

  /** Purchase tokens go into URLs; nothing about the call is logged. undefined = Google does not know it (400/404/410). */
  private async call(method: "GET" | "POST", path: string): Promise<Record<string, unknown> | undefined> {
    let res: Response;
    try {
      res = await this.fetchFn(API + encodeURIComponent(this.config.packageName) + "/" + path, {
        method,
        headers: { authorization: "Bearer " + (await this.bearer()), ...(method === "POST" ? { "content-type": "application/json" } : {}) },
        ...(method === "POST" ? { body: "{}" } : {}),
        signal: AbortSignal.timeout(15_000),
      });
    } catch { throw new StoreUnreachable(); }
    if (res.status === 400 || res.status === 404 || res.status === 410) return undefined;
    if (!res.ok) throw new StoreUnreachable();
    return (await res.json().catch(() => ({}))) as Record<string, unknown>;
  }

  async subscription(token: string): Promise<PlaySubscription | undefined> {
    return (await this.call("GET", "purchases/subscriptionsv2/tokens/" + encodeURIComponent(token))) as PlaySubscription | undefined;
  }

  async product(token: string): Promise<PlayProduct | undefined> {
    return (await this.call("GET", "purchases/productsv2/tokens/" + encodeURIComponent(token))) as PlayProduct | undefined;
  }

  async acknowledge(kind: "subscription" | "one_time", productId: string, token: string): Promise<void> {
    const path = (kind === "subscription" ? "purchases/subscriptions/" : "purchases/products/") + encodeURIComponent(productId) + "/tokens/" + encodeURIComponent(token) + ":acknowledge";
    // A failed acknowledge is retried when the client sends the receipt again (store_unreachable).
    if (!(await this.call("POST", path))) throw new StoreUnreachable();
  }

  async consume(productId: string, token: string): Promise<void> {
    if (!(await this.call("POST", "purchases/products/" + encodeURIComponent(productId) + "/tokens/" + encodeURIComponent(token) + ":consume"))) throw new StoreUnreachable();
  }

  static subscriptionAnswer(productId: string, sub: PlaySubscription | undefined, now: number): Answer {
    if (!sub) return { alive: false, productId };
    const line = sub.lineItems?.find((l) => l.productId === productId);
    const expiry = Date.parse(line?.expiryTime ?? "");
    const expiresAt = Number.isNaN(expiry) ? undefined : new Date(expiry).toISOString();
    const state = sub.subscriptionState ?? "";
    // CANCELED keeps access until the paid period ends.
    const alive = !!line && (ALIVE.has(state) || (state === "SUBSCRIPTION_STATE_CANCELED" && !Number.isNaN(expiry) && expiry > now));
    // Over only on a state Google stated: EXPIRED, or CANCELED with a stated expiry already past. ON_HOLD, PAUSED, PENDING can come back.
    const ended = !!line && (state === "SUBSCRIPTION_STATE_EXPIRED" || (state === "SUBSCRIPTION_STATE_CANCELED" && !Number.isNaN(expiry) && expiry <= now));
    const m = sub.externalAccountIdentifiers?.obfuscatedExternalAccountId;
    return { alive, productId, ...(expiresAt ? { expiresAt } : {}), ...(ended ? { ended: true as const } : {}), ...(m ? { mark: m.toLowerCase() } : {}) };
  }

  /** The answer for [productId] as a line the store states; no such line: not alive. CANCELLED is over; PENDING is not. */
  static productAnswer(productId: string, p: PlayProduct | undefined): Answer {
    const line = p?.productLineItem?.some((l) => l.productId === productId);
    if (!p || !line) return { alive: false, productId };
    const state = p.purchaseStateContext?.purchaseState;
    const m = p.obfuscatedExternalAccountId;
    return { alive: state === "PURCHASED", productId, ...(state === "CANCELLED" ? { ended: true as const } : {}), ...(m ? { mark: m.toLowerCase() } : {}) };
  }

  async ask(ref: Ref): Promise<Answer> {
    if (ref.kind === "subscription") return GoogleStore.subscriptionAnswer(ref.productId, await this.subscription(ref.id), this.now());
    return GoogleStore.productAnswer(ref.productId, await this.product(ref.id));
  }
}
