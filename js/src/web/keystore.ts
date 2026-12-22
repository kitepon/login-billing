import { BrowserError } from "./codec.js";

/** What a browser keeps for one app: a non-extractable ECDSA P-256 pair and the account (a hash of provider and subject, never the subject itself) it was made for. */
export interface StoredKey { pair: CryptoKeyPair; account: string }

export interface KeyStore {
  get(): Promise<StoredKey | undefined>;
  put(key: StoredKey): Promise<void>;
  delete(): Promise<void>;
  /** 1.67: the key pair made for a sign-in that is on its way (the same-tab redirect); it is not the active key until finishRequest puts it. */
  getPending(): Promise<CryptoKeyPair | undefined>;
  putPending(pair: CryptoKeyPair): Promise<void>;
  deletePending(): Promise<void>;
}

/** For tests and for a page that must not keep anything across a reload. */
export class MemoryKeyStore implements KeyStore {
  private kept: StoredKey | undefined;
  private pending: CryptoKeyPair | undefined;
  async get(): Promise<StoredKey | undefined> { return this.kept; }
  async put(key: StoredKey): Promise<void> { this.kept = key; }
  async delete(): Promise<void> { this.kept = undefined; }
  async getPending(): Promise<CryptoKeyPair | undefined> { return this.pending; }
  async putPending(pair: CryptoKeyPair): Promise<void> { this.pending = pair; }
  async deletePending(): Promise<void> { this.pending = undefined; }
}

const OBJECTS = "key";
const RECORD = "k";
const PENDING_RECORD = "p";

/** One request on the object store of the IndexedDB database `name` (made on first use), the database closed again after it. */
export async function runIdb<T>(name: string, mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const r = indexedDB.open(name, 1);
    r.onupgradeneeded = () => { r.result.createObjectStore(OBJECTS); };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(new BrowserError("store_failed"));
  });
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction(OBJECTS, mode);
      const req = f(tx.objectStore(OBJECTS));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = tx.onabort = () => reject(new BrowserError("store_failed"));
    });
  } finally {
    db.close();
  }
}

/** The product origin's IndexedDB, one database per app id, never synced. A CryptoKey is stored as it is (structured clone), so the private key stays non-extractable. */
export class IndexedDbKeyStore implements KeyStore {
  private readonly name: string;
  constructor(appId: string) { this.name = "login-billing:" + appId; }

  private run<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> { return runIdb(this.name, mode, f); }

  async get(): Promise<StoredKey | undefined> {
    const v = await this.run<StoredKey | undefined>("readonly", (s) => s.get(RECORD));
    return v && typeof v.account === "string" && v.pair?.privateKey && v.pair.publicKey ? v : undefined;
  }
  async put(key: StoredKey): Promise<void> { await this.run("readwrite", (s) => s.put(key, RECORD)); }
  async delete(): Promise<void> { await this.run("readwrite", (s) => s.delete(RECORD)); }

  async getPending(): Promise<CryptoKeyPair | undefined> {
    const v = await this.run<CryptoKeyPair | undefined>("readonly", (s) => s.get(PENDING_RECORD));
    return v?.privateKey && v.publicKey ? v : undefined;
  }
  async putPending(pair: CryptoKeyPair): Promise<void> { await this.run("readwrite", (s) => s.put(pair, PENDING_RECORD)); }
  async deletePending(): Promise<void> { await this.run("readwrite", (s) => s.delete(PENDING_RECORD)); }
}
