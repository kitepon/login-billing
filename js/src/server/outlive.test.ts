// Contract 1.33: no credential outlives the refusal records that applied when its issuing call read them (Airi's t9f, question 1).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createLoginBilling, createHandler, MemoryStorage, LoginBillingError, RENEWED_PASS_HEADER, type LoginBillingConfig } from "./index.js";
import { SUB, EMAIL } from "../testing/fixtures.js";
import { createTestKit } from "../testing/index.js";

const KKEY = new Uint8Array(32).fill(7);
const PASSKEY = new Uint8Array(32).fill(9);
const BUNDLE = "dev.example.app";
const DAY = 86_400_000;
const HOUR = 3_600_000;
const LIFE = 14 * DAY;

let clock = Date.parse("2026-11-20T00:00:00Z");
const now = () => clock;
const kit = await createTestKit({ now });

/** Runs [run] once, right after the [n]-th read of [key]: a refusal written after the call read the records and before it issues. */
class HookStorage extends MemoryStorage {
  hook?: { key: string; n: number; run: () => Promise<unknown> };
  override async get(key: string) {
    const v = await super.get(key);
    const h = this.hook;
    if (h && key === h.key && --h.n === 0) { this.hook = undefined; await h.run(); }
    return v;
  }
}

function make(storage: MemoryStorage, extra: Partial<LoginBillingConfig> = {}) {
  return createLoginBilling({
    signIn: { apple: [BUNDLE] },
    stores: { apple: kit.appleStore(BUNDLE) },
    products: [{ productId: "monthly", store: "apple", kind: "subscription" }],
    kKey: KKEY,
    passKeys: { current: { id: "k1", key: PASSKEY } },
    storage,
    fetch: kit.fetch,
    now,
    ...extra,
  });
}
type LB = ReturnType<typeof make>;

const sha = async (s: string) => Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))).toString("hex");
async function signIn(lb: LB, rest: Record<string, unknown> = {}) {
  const { nonce } = await lb.signInNonce();
  const idToken = await kit.signIdToken({ iss: "https://appleid.apple.com", aud: BUNDLE, sub: SUB, exp: Math.floor(clock / 1000) + 600, iat: Math.floor(clock / 1000), email: EMAIL, nonce: await sha(nonce) });
  return lb.signIn({ provider: "apple", idToken, nonce, receipts: [{ store: "apple", transactionId: "1001" }], ...rest });
}
const refused = (e: unknown) => e instanceof LoginBillingError && /^(pass_|ticket_ended$|slot_gone$)/.test(e.code);

type Ctx = { lb: LB; target: { pass: string; k: string }; other: { pass: string } };
const writes: Record<string, (c: Ctx) => Promise<unknown>> = {
  "a stopOthers sign-in": (c) => signIn(c.lb, { stopOthers: true }),
  "endAllLogins": (c) => c.lb.endAllLogins(c.other.pass),
  "refuse": async (c) => c.lb.refuse(c.other.pass, (await c.lb.check(c.target.pass)).passId),
  "signOut": (c) => c.lb.signOut(c.target.pass),
  "a pass replaced by a sign-in": (c) => signIn(c.lb, { replaces: c.target.pass }),
};
/** Each issuing call: the reads of notbefore:K before it issues, and the call itself, answering the credential it issued. */
const calls: Record<string, { reads: number; before?: (c: Ctx) => Promise<unknown>; run: (c: Ctx, prep: unknown) => Promise<{ pass?: string; ticket?: string }> }> = {
  "check with a renewal due": { reads: 1, run: async (c) => ({ pass: (await c.lb.check(c.target.pass)).renewedPass }) },
  "a product request that renews": {
    reads: 1,
    run: async (c) => {
      const h = createHandler(c.lb, { prefix: "/auth/v1", origins: ["https://app.example"] });
      const r = await h.authenticate(new Request("https://api.example/api/me", { headers: { authorization: "Bearer " + c.target.pass } }));
      return { pass: r.headers.get(RENEWED_PASS_HEADER) ?? undefined };
    },
  },
  "attachReceipt": { reads: 1, run: async (c) => ({ pass: (await c.lb.attachReceipt(c.target.pass, [{ store: "apple", transactionId: "1001" }])).pass }) },
  "a handoff confirm followed by its take": {
    reads: 2,
    before: async (c) => {
      const s = await c.lb.handoffStart({ deviceLabel: "PC" });
      await c.lb.handoffApprove(c.target.pass, { slotId: s.slotId });
      return s;
    },
    run: async (c, prep) => {
      const s = prep as { slotId: string; takeSecret: string };
      await c.lb.handoffConfirm(c.target.pass, { slotId: s.slotId });
      return { pass: ((await c.lb.handoffTake({ slotId: s.slotId, takeSecret: s.takeSecret })) as { pass: string }).pass };
    },
  },
  "a proof start followed by its take": {
    reads: 2,
    run: async (c) => {
      const aud = "https://home.example:8443", nonce = "server-nonce-12345";
      const { code } = await c.lb.proveStart(c.target.pass, { audience: aud, nonce, ticketFor: "ticket-value" });
      return { ticket: (await c.lb.proveTake({ code, audience: aud, nonce })).ticket };
    },
  },
};

async function setup() {
  clock = Date.parse("2026-11-20T00:00:00Z");
  kit.reset();
  const storage = new HookStorage(now);
  const lb = make(storage);
  const k = await lb.deriveK("apple", SUB);
  kit.apple.transactions["1001"] = { transactionId: "1001", originalTransactionId: "1001", productId: "monthly", bundleId: BUNDLE, appAccountToken: k, type: "Auto-Renewable Subscription", expiresDate: clock + 60 * DAY } as never;
  kit.apple.status["1001"] = 1;
  const target = await signIn(lb);
  const other = await signIn(lb);
  clock += 25 * HOUR; // a renewal is due
  return { storage, c: { lb, target, other } as Ctx };
}

for (const [writeName, write] of Object.entries(writes)) for (const [callName, call] of Object.entries(calls)) {
  test(`1.33: ${writeName} landing inside ${callName}: the issued credential is refused once the record's life is over, and nothing renews it`, async () => {
    const { storage, c } = await setup();
    const prep = await call.before?.(c);
    let written = 0;
    storage.hook = { key: "notbefore:" + c.target.k, n: call.reads, run: async () => { clock += 1000; written = clock; await write(c); } };
    const issued = await call.run(c, prep);
    assert.ok(written, "the write landed inside the call");
    assert.ok(issued.pass ?? issued.ticket, "the call issued a credential after the write");
    clock = written + LIFE; // the record is gone
    if (issued.pass) await assert.rejects(c.lb.check(issued.pass), refused, "the pass");
    if (issued.ticket) await assert.rejects(c.lb.ticketCheck({ ticket: issued.ticket }), refused, "the ticket");
  });

  test(`1.33: ${writeName} landing before ${callName}: refused at once`, async () => {
    const { c } = await setup();
    const prep = await call.before?.(c);
    clock += 1000;
    await write(c);
    let issued: { pass?: string; ticket?: string } | undefined;
    try { issued = await call.run(c, prep); } catch (e) { assert.ok(refused(e), String(e)); return; }
    assert.fail("the call went through: " + JSON.stringify(Object.keys(issued ?? {})));
  });
}

test("1.33: ticketDays above passLifetimeDays is refused when the server part is made; equal is allowed", () => {
  assert.throws(() => make(new MemoryStorage(now), { ticketDays: 15 }), /ticketDays/);
  assert.throws(() => make(new MemoryStorage(now), { passLifetimeDays: 7, ticketDays: 8 }), /ticketDays/);
  assert.ok(make(new MemoryStorage(now), { passLifetimeDays: 7, ticketDays: 7 }));
});

test("1.33: a pass and a ticket made in the ordinary way are valid until their lifetime less one hour, and not after", async () => {
  const { c } = await setup();
  clock -= 25 * HOUR;
  const start = clock;
  const aud = "https://home.example:8443", nonce = "server-nonce-12345";
  const { code } = await c.lb.proveStart(c.target.pass, { audience: aud, nonce, ticketFor: "v" });
  const ticket = (await c.lb.proveTake({ code, audience: aud, nonce })).ticket!;
  clock = start + LIFE - HOUR;
  assert.equal((await c.lb.check(c.target.pass)).k, c.target.k, "the pass at its lifetime less one hour");
  assert.equal((await c.lb.ticketCheck({ ticket })).value, "v", "the ticket too");
  clock += 1;
  await assert.rejects(c.lb.check(c.other.pass), (e: unknown) => e instanceof LoginBillingError && e.code === "pass_expired", "one millisecond later");
  await assert.rejects(c.lb.ticketCheck({ ticket }), (e: unknown) => e instanceof LoginBillingError && e.code === "ticket_ended");
});
