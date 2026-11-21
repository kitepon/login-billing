import { es256Signer, jwsPayload as rawPayload, signJwt, type JwtSigner } from "../crypto.js";
import type { Ref } from "../pass.js";
import { ReceiptInvalid, StoreUnreachable, type Answer, type StoreClient } from "./types.js";

export type AppleStoreConfig = {
  bundleId: string;
  issuerId: string;
  keyId: string;
  /** App Store Connect API key (.p8, PKCS#8 PEM). */
  privateKey: string;
  /** Ask the sandbox when production does not know the transaction (TestFlight, review). Default true. */
  allowSandbox?: boolean;
};

const HOSTS = { production: "https://api.storekit.itunes.apple.com", sandbox: "https://api.storekit-sandbox.itunes.apple.com" } as const;

export type AppleTransaction = {
  transactionId?: string;
  originalTransactionId?: string;
  productId?: string;
  bundleId?: string;
  type?: string;
  quantity?: number;
  expiresDate?: number;
  revocationDate?: number;
  appAccountToken?: string;
};

/** A store answer that cannot be parsed counts as unreachable; its text never reaches an error. */
function jwsPayload(jws: string): Record<string, unknown> {
  try { return rawPayload(jws); } catch { throw new StoreUnreachable(); }
}

const iso = (ms?: number) => (typeof ms === "number" ? new Date(ms).toISOString() : undefined);

export class AppleStore implements StoreClient {
  private signer?: Promise<JwtSigner>;
  private token?: { value: string; until: number };

  constructor(private readonly config: AppleStoreConfig, private readonly fetchFn: typeof fetch, private readonly now: () => number) {}

  private async bearer(): Promise<string> {
    if (this.token && this.token.until > this.now()) return this.token.value;
    this.signer ??= es256Signer(this.config.privateKey);
    const iat = Math.floor(this.now() / 1000);
    const value = await signJwt({ alg: "ES256", kid: this.config.keyId, typ: "JWT" }, { iss: this.config.issuerId, iat, exp: iat + 600, aud: "appstoreconnect-v1", bid: this.config.bundleId }, await this.signer);
    this.token = { value, until: this.now() + 540_000 };
    return value;
  }

  /** GET on one environment. undefined = Apple does not know it there (404). */
  private async get(env: keyof typeof HOSTS, path: string): Promise<Record<string, unknown> | undefined> {
    let res: Response;
    try {
      res = await this.fetchFn(HOSTS[env] + path, { headers: { authorization: "Bearer " + (await this.bearer()) }, signal: AbortSignal.timeout(15_000) });
    } catch { throw new StoreUnreachable(); }
    if (res.status === 404) return undefined;
    if (!res.ok) throw new StoreUnreachable();
    return (await res.json().catch(() => { throw new StoreUnreachable(); })) as Record<string, unknown>;
  }

  /** Transaction info by any transaction id. Production first, then sandbox. */
  async transaction(transactionId: string): Promise<{ tx: AppleTransaction; sandbox: boolean }> {
    if (!/^[0-9]{1,32}$/.test(transactionId)) throw new ReceiptInvalid();
    const path = "/inApps/v1/transactions/" + transactionId;
    let sandbox = false;
    let body = await this.get("production", path);
    if (!body && this.config.allowSandbox !== false) { body = await this.get("sandbox", path); sandbox = true; }
    const signed = body?.signedTransactionInfo;
    if (typeof signed !== "string") throw new ReceiptInvalid();
    const tx = jwsPayload(signed) as AppleTransaction;
    if (tx.bundleId !== this.config.bundleId) throw new ReceiptInvalid();
    return { tx, sandbox };
  }

  async ask(ref: Ref): Promise<Answer> {
    const env = ref.sandbox ? "sandbox" : "production";
    if (ref.kind === "one_time") {
      const body = await this.get(env, "/inApps/v1/transactions/" + ref.id);
      const signed = body?.signedTransactionInfo;
      if (typeof signed !== "string") return { alive: false, productId: ref.productId };
      const tx = jwsPayload(signed) as AppleTransaction;
      return { alive: !tx.revocationDate, productId: tx.productId ?? ref.productId, ...(tx.revocationDate ? { ended: true as const } : {}), ...mark(tx) };
    }
    const body = await this.get(env, "/inApps/v1/subscriptions/" + ref.id);
    const items = ((body?.data as { lastTransactions?: unknown[] }[] | undefined) ?? []).flatMap((g) => g.lastTransactions ?? []) as { status?: number; originalTransactionId?: string; signedTransactionInfo?: string; signedRenewalInfo?: string }[];
    const item = items.find((t) => t.originalTransactionId === ref.id);
    if (!item?.signedTransactionInfo) return { alive: false, productId: ref.productId };
    const tx = jwsPayload(item.signedTransactionInfo) as AppleTransaction;
    const renewal = item.signedRenewalInfo ? (jwsPayload(item.signedRenewalInfo) as { gracePeriodExpiresDate?: number }) : {};
    // 1 active, 4 billing grace period: paid. 2 expired, 3 billing retry, 5 revoked, anything else: not alive.
    const alive = (item.status === 1 || item.status === 4) && !tx.revocationDate;
    // Over for everybody only when Apple says so: 2 expired, 5 revoked, or a revocation date. 3 (billing retry) can come back.
    const ended = item.status === 2 || item.status === 5 || !!tx.revocationDate;
    const expiresAt = item.status === 4 ? iso(renewal.gracePeriodExpiresDate) ?? iso(tx.expiresDate) : iso(tx.expiresDate);
    return { alive, productId: tx.productId ?? ref.productId, ...(expiresAt ? { expiresAt } : {}), ...(ended ? { ended: true as const } : {}), ...mark(tx) };
  }
}

const mark = (tx: AppleTransaction) => (typeof tx.appAccountToken === "string" && tx.appAccountToken ? { mark: tx.appAccountToken.toLowerCase() } : {});
