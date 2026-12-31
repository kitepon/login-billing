// The team model (contract 1.64 section 12, docs/team.md). WebCrypto only (Node >= 22 and workerd). No node: imports.
// The server keeps per member a one-way name hash, a role and one secret record wrapped through the master-key window; it checks an identity token inside one request
// and keeps nothing of it. Nothing is ever logged and no input is echoed: errors carry codes only.
import { b64u, fromB64u, randomBytes, sha256, utf8 } from "../crypto.js";
import { dataKeys, zero, type DataKeys, type DkRec, type KeyVersions } from "./datakeys.js";
import { refuse, TeamError } from "./errors.js";
import { canonical, headerValue, importPub, KeyholeError, normalOrigin, parseBody, readAdd, serializeKeyholes, verifies, type Keyholes, type KeyholeRequest, type KeyholePolicy } from "./keyholes.js";
import { tokenChecker, tokenHint, type Provider } from "../identity.js";
import type { TeamOps, TeamStore } from "./teamstore.js";
import type { KeyWindow } from "./window.js";

export type TeamRole = "representative" | "administrator" | "member";

export interface TeamRules {
  /** Required, no default: a team with no signed team request for longer than this many days AND whose writable-until (store or migration date) has been past for longer than this many days is deleted by sweep() (the team record keeps lastActive, day precision). A team paid and writable is kept however long nobody opens it. */
  inactiveDays: number;
  /** The Owner's "payment checked before a QR is shown": team/qr is refused while the team's writable-until has passed. Default true. */
  inviteNeedsPaid?: boolean;
  /** The data key is rotated lazily at the first use after this many days. Default 30. */
  rotateDays?: number;
  /** keys/others by R takes effect this many hours after the newest open recovery note. Default 72. */
  recoveryHoldHours?: number;
  /** Seconds the unwrapped data keys may stay in memory between calls (default 0, at most 600). */
  keyCacheSeconds?: number;
}

export type TeamEvent =
  | { type: "team-created" | "member-joined" | "recovery-cancelled" | "member-claimed"; team: string; member: string }
  | { type: "member-removed" | "member-left" | "recovered"; team: string; member: string; keys: string[] }
  | { type: "role-changed"; team: string; member: string; role: TeamRole }
  | { type: "until-written"; team: string; until: number }
  | { type: "key-rotated"; team: string; n: number }
  | { type: "team-deleted"; team: string; keys: string[] };

export interface TeamsConfig {
  appId: string;
  /** The server's own origin (as createKeyholes, and the same one). When it is https, team/key answers only a request that came over TLS. */
  origin: string;
  store: TeamStore;
  keyholes: Keyholes;
  window: KeyWindow;
  audiences: { google: string[]; apple: string[] };
  rules: TeamRules;
  now?: () => number;
  random?: (n: number) => Uint8Array;
  fetch?: typeof fetch;
  onEvent?: (event: TeamEvent) => unknown;
}

export type { DataKeys, KeyVersions };

export interface Teams {
  /** team/* and keys/accept, keys/admit, keys/others (the team-entry rules first, then section 11 unchanged). Mount it where the product mounts keyholes.handle. */
  handle(request: KeyholeRequest): Promise<Response>;
  /** For the product's own routes: the keyholes check plus the member and the team's writable-until. */
  verify(request: KeyholeRequest): Promise<{ team: string; entry: string; role: TeamRole; key: string; writableUntil: number | null; writable: boolean }>;
  withDataKey<T>(team: string, fn: (keys: DataKeys) => T | Promise<T>): Promise<T>;
  /** The team's key version numbers, without unwrapping anything (12.6). */
  keyVersions(team: string): Promise<KeyVersions>;
  /** 12.9: extends a team's writable-until (server API, no route): now < until <= now + 400 days; a later date is kept. */
  grantUntil(team: string, until: number): Promise<{ until: number; writable: boolean }>;
  seal(team: string, context: string, plain: Uint8Array): Promise<Uint8Array>;
  open(team: string, context: string, record: Uint8Array): Promise<Uint8Array>;
  reseal(team: string, context: string, record: Uint8Array): Promise<Uint8Array>;
  rotate(team: string): Promise<number>;
  retire(team: string, n: number): Promise<void>;
  rewrapAll(from: string, to: string): Promise<{ rewrapped: number; remaining: number }>;
  sweep(): Promise<{ rotated: number; executed: number; dropped: number; deleted: number }>;
  /** 12.9 (0.27.2): the name hash devices make for `name` in `team` (name_invalid when it does not normalise). */
  nameHash(team: string, name: string): Promise<string>;
  /** 12.9: the converter's call on the switch day (server API, no route): the team and its unclaimed members in one write, exactly one representative; writableUntil is the migration date. */
  migrate(o: { team?: string; members: { nameHash: string; role: TeamRole }[]; writableUntil: number }): Promise<{ team: string; members: { nameHash: string; member: string }[] }>;
  /** 12.9: a one-time ticket (10 minutes) for an unclaimed member, after the product's own check of the person's old login. */
  claimTicket(team: string, nameHash: string): Promise<string>;
}

const MIN = 60_000, HOUR = 3_600_000, DAY = 86_400_000;
const Q_MS = 10 * MIN, ADD_WINDOW_MS = 10 * MIN, NOTE_MS = 30 * DAY, UNTIL_SKEW_MS = 10 * MIN, UNTIL_CAP_MS = 400 * DAY, LOCK_FIRST_MS = 15 * MIN, LOCK_MAX_MS = 24 * HOUR;
const ROUTE = /\/(team\/(create|claim|qr|join|recover\/begin|recover\/authorize|recover|cancel-recovery|rekey|invite\/revoke|invite\/list|invite|role|remove|leave|delete|until|me|key)|keys\/(start|accept|admit|others|leave|me|recovery|recover))$/;

interface TeamRec { team: string; rep: string; salt: string; lastActive: number; until: Until | MigrationUntil | null; dk: DkRec; created: number }
interface Until { until: number; issued: number; signer: string; s: string }
/** The migration's date (12.9): the operator's statement, no signature. */
interface MigrationUntil { until: number; source: "migration" }
interface MemberRec { entry: string; team: string; nameHash: string; role: TeamRole; secret?: { keyName: string; blob: string }; claimed?: false; created: number }
interface TicketRec { team: string; member: string; exp: number }
interface InviteRec { team: string; member: string; created: number }
interface QRec { team: string; idHash: string; exp: number }
/** `key` absent: a self-only link (12.3, 1.77), for whichever new device proves the same member. */
interface ReplacementRec { team: string; entry: string; sponsor: string; key?: string; exp: number }
/** A recovery: the new key may be admitted once (accepted), and is never an older key of a later recovery (SEC-150). */
interface NoteRec { team: string; entry: string; newKey: string; at: number; olderKeys: string[]; pendingOthers?: { at: number }; accepted?: true }
interface RateRec { hourStart: number; count: number; fails: number; lockUntil: number; lockMs: number; last: number }
type Secret = { v: string; kind: "password" | "apple" | "google"; check: string; rblob: string };
type Ctx = { key: string; entry: string; member: MemberRec; team: TeamRec; nonce: string };

const isB64 = (s: unknown, len: number): s is string => typeof s === "string" && s.length === len && canonical(s);
const str = (b: Record<string, unknown>, k: string): string => (typeof b[k] === "string" ? (b[k] as string) : refuse("bad_request"));
const same = (a: string, b: string): boolean => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };

/** The name as the devices normalise it (docs/team.md, vectors/team names): NFKC, white space collapsed to one space and trimmed, A-Z lower-cased, 1 to 32 code points, no control characters; null when it does not fit. */
const WS = /[\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+/g;
function normName(name: string): string | null {
  const s = name.normalize("NFKC").replace(WS, " ").replace(/^ | $/g, "");
  if (/[\u0000-\u001f\u007f-\u009f]/.test(s)) return null;
  const t = s.replace(/[A-Z]/g, (c) => c.toLowerCase());
  const n = [...t].length;
  return n >= 1 && n <= 32 ? t : null;
}

export function createTeams(config: TeamsConfig): Teams {
  const { appId, store, keyholes, window: win, onEvent } = config;
  const now = config.now ?? Date.now;
  const random = config.random ?? randomBytes;
  if (!config.rules || !Number.isInteger(config.rules.inactiveDays) || config.rules.inactiveDays < 1) throw new Error("teams: rules.inactiveDays is required (a whole number of days, at least 1; there is no default)");
  const rules = { inviteNeedsPaid: config.rules.inviteNeedsPaid ?? true, rotateDays: config.rules.rotateDays ?? 30, recoveryHoldHours: config.rules.recoveryHoldHours ?? 72, keyCacheSeconds: Math.min(Math.max(config.rules.keyCacheSeconds ?? 0, 0), 600), inactiveDays: config.rules.inactiveDays };
  const origin = normalOrigin(config.origin, "teams");
  if (origin !== keyholes.origin) throw new Error("teams: origin must be the keyholes' origin");
  const checkToken = tokenChecker({ audiences: config.audiences, ...(config.fetch ? { fetch: config.fetch } : {}), now }, refuse);
  const holdMs = rules.recoveryHoldHours * HOUR;

  const get = async <T>(key: string): Promise<T | undefined> => (await store.record(key)) as T | undefined;
  const list = async <T>(prefix: string): Promise<[string, T][]> => (await store.records(prefix)) as [string, T][];
  const sha = async (text: string) => b64u(await sha256(utf8(text)));
  const emit = async (...events: TeamEvent[]) => { if (!onEvent) return; for (const e of events) { try { await onEvent(e); } catch { /* the product's failure is the product's */ } } };
  async function membership<T>(run: (events: TeamEvent[]) => Promise<T>): Promise<T> {
    const events: TeamEvent[] = [];
    try { return await serializeKeyholes(store, () => run(events)); }
    finally { await emit(...events); }
  }
  // SEC-151: one queue for everything that writes a team record or a keyhole. The data key's own steps (rotate, retire, rewrap) take it too, so they never interleave with a route; code already inside it must not take it again.
  const locked = <T>(_team: string, f: () => Promise<T>): Promise<T> => serializeKeyholes(store, f);

  const teamRec = async (team: string) => (await get<TeamRec>("team:" + team)) ?? refuse("not_member");
  // the data key (12.6) is the one implementation in datakeys.ts, shared with createDataSets
  const dkc = dataKeys({
    appId, win, now, random, rotateDays: rules.rotateDays, keyCacheSeconds: rules.keyCacheSeconds, locked,
    read: async (team) => (await get<TeamRec>("team:" + team))?.dk,
    update: async (team, f) => { const rec = await teamRec(team); const dk = await f(rec.dk); if (dk !== rec.dk) await store.write({ set: [], delete: [], put: [["team:" + team, { ...rec, dk }]] }); },
    missing: () => refuse("not_member"),
    onRotated: (team, n) => emit({ type: "key-rotated", team, n }),
  });
  const { withDataKey, seal, open, reseal, rotate, rotateIfDue, retire, keyVersions } = dkc;

  // ---- window: every wrapped item keeps its key name beside the blob
  async function wrapped(data: Uint8Array, aad: string): Promise<{ keyName: string; blob: string }> {
    const keyName = await win.current();
    return { keyName, blob: b64u(await win.wrap(keyName, data, aad)) };
  }
  const memberAad = (team: string, entry: string) => `lbt1/member|${appId}|${team}|${entry}`;
  async function secretOf(m: MemberRec): Promise<Secret> {
    if (!m.secret) return refuse("not_member"); // an unclaimed member (12.9) has none
    const plain = await win.unwrap(m.secret.keyName, fromB64u(m.secret.blob), memberAad(m.team, m.entry));
    try { return JSON.parse(new TextDecoder().decode(plain)) as Secret; } finally { zero(plain); }
  }
  const wrapSecret = (team: string, entry: string, s: Secret) => wrapped(utf8(JSON.stringify({ v: s.v, kind: s.kind, check: s.check, rblob: s.rblob })), memberAad(team, entry));

  // ---- the provider's keys are fetched before the queue (a slow fetch must not stall it); nothing inside it fetches any
  const warmed = new WeakMap<object, Provider>();
  async function warmFor(route: string, body: Record<string, unknown>): Promise<void> {
    if (typeof body.token !== "string") return;
    const hint = tokenHint(body.token);
    const kind = route === "recover" ? hint.provider : body.kind;
    if (kind !== "google" && kind !== "apple") return;
    warmed.set(body, kind);
    await checkToken.warm(kind, hint.kid);
  }

  // ---- rate limits (counters live outside the one write of a change, so a refusal still counts)
  async function hourly(key: string, limit: number): Promise<RateRec> {
    const at = now();
    const r = (await get<RateRec>(key)) ?? { hourStart: at, count: 0, fails: 0, lockUntil: 0, lockMs: 0, last: at };
    r.last = at;
    if (at - r.hourStart >= HOUR) { r.hourStart = at; r.count = 0; }
    if (r.lockUntil > at) refuse("too_many_attempts", Math.ceil((r.lockUntil - at) / 1000));
    if (r.count >= limit) refuse("too_many_attempts", Math.ceil((r.hourStart + HOUR - at) / 1000));
    r.count++;
    await store.write({ set: [], delete: [], put: [[key, r]] });
    return r;
  }
  async function failed(key: string, r: RateRec): Promise<void> {
    r.fails++; r.last = now();
    if (r.fails >= 5) { r.lockMs = r.lockMs ? Math.min(r.lockMs * 2, LOCK_MAX_MS) : LOCK_FIRST_MS; r.lockUntil = now() + r.lockMs; }
    await store.write({ set: [], delete: [], put: [[key, r]] });
  }
  async function succeeded(key: string, r: RateRec): Promise<void> { r.last = now(); r.fails = 0; r.lockMs = 0; r.lockUntil = 0; await store.write({ set: [], delete: [], put: [[key, r]] }); }

  // ---- checks shared by the routes
  /** lastActive, day precision, written at most once a day (the inactivity sweep reads it). */
  async function touch(t: TeamRec): Promise<TeamRec> {
    const day = Math.floor(now() / DAY) * DAY;
    if (t.lastActive >= day) return t;
    await store.write({ set: [], delete: [], put: [["team:" + t.team, { ...t, lastActive: day }]] });
    return teamRec(t.team);
  }
  const writableOf = (t: TeamRec) => ({ writableUntil: t.until?.until ?? null, writable: !!t.until && t.until.until > now() });

  async function ctxOf(req: KeyholeRequest, events?: TeamEvent[]): Promise<Ctx> {
    if (!events) return membership((pending) => ctxOf(req, pending));
    const s = await keyholes.signed(req);
    if (!s.hole) return refuse("not_signed_in");
    const member = await get<MemberRec>("member:" + s.hole.entry);
    if (!member) return refuse("not_member");
    let team = await teamRec(member.team);
    if ((await runDue(member.team, events)) > 0) {
      if (!(await store.keyhole(s.key))) return refuse("not_signed_in"); // this very device was removed by the hold that just ended
      team = await teamRec(member.team);
    }
    return { key: s.key, entry: s.hole.entry, member, team: await touch(team), nonce: s.nonce };
  }

  /** Executes the removals of other devices that keys/others by R asked for and whose hold has passed. */
  async function runDue(teamId: string, events: TeamEvent[]): Promise<number> {
    let executed = 0;
    for (const [k, note] of await list<NoteRec>(`note:${teamId}:`)) {
      if (!note.pendingOthers || note.at + holdMs > now()) continue;
      const gone = (await store.keys(note.entry)).filter((h) => h.role !== "parent" && h.key !== note.newKey); // the recovered device is the one that asked: it stays
      const rest = { ...note }; delete rest.pendingOthers;
      await store.write({ set: [], delete: gone.map((h) => h.key), put: [[k, rest]] });
      events.push({ type: "recovered", team: teamId, member: note.entry, keys: gone.map((h) => h.key) });
      executed++;
    }
    return executed;
  }

  async function openNotes(teamId: string, entry: string): Promise<[string, NoteRec][]> {
    return (await list<NoteRec>(`note:${teamId}:${entry}:`)).filter(([, n]) => n.at + NOTE_MS > now());
  }

  /** The q of a QR: live, for this team, within its attempt limit; and the invite behind it live with a maker that still has the right. */
  async function useQ(teamId: string, q: unknown, forPay: boolean): Promise<void> {
    if (!isB64(q, 22)) return refuse("bad_request");
    const qHash = await sha(q);
    const r = await get<QRec>("q:" + qHash);
    if (!r || r.exp <= now() || r.team !== teamId) return refuse("qr_expired");
    const tries = (await get<{ n: number }>("rateq:" + qHash)) ?? { n: 0 };
    if (tries.n >= 30) return refuse("too_many_attempts", Math.ceil((r.exp - now()) / 1000));
    await store.write({ set: [], delete: [], put: [["rateq:" + qHash, { n: tries.n + 1, last: now() }]] });
    const inv = await get<InviteRec>("invite:" + r.idHash);
    const maker = inv && (await get<MemberRec>("member:" + inv.member));
    if (!inv || inv.team !== teamId || !maker || maker.team !== teamId || maker.role === "member") return refuse("invite_invalid");
    if (forPay && rules.inviteNeedsPaid) {
      const t = await get<TeamRec>("team:" + teamId);
      if (!t || !writableOf(t).writable) return refuse("team_not_paid");
    }
  }

  /** The add of the new key's own R (create, join, cancel, rekey): the signer is a fresh, canonical R that is no keyhole yet; the key is the request's own. */
  async function takeRAdd(body: Record<string, unknown>, key: string): Promise<{ rpub: string }> {
    const add = readAdd(body);
    if (add.key !== key) return refuse("add_not_yours");
    if (add.role !== "child" || add.signer === add.key || !(await importPub(add.signer))) return refuse("add_invalid");
    if (await store.keyhole(add.signer)) return refuse("add_invalid");
    const text = ["lbk1", "add", appId, add.key, add.role, String(add.issued), add.signer].join("\n");
    if (!(await verifies(add.signer, text, add.s))) return refuse("add_invalid");
    const at = now();
    if (Math.abs(add.issued - at) > ADD_WINDOW_MS) throw new KeyholeError("time_off", at);
    if (!(await store.useOnce(`a:${await sha(text)}`, add.issued + ADD_WINDOW_MS))) return refuse("add_used");
    return { rpub: add.signer };
  }

  /** The secret fields and their proof (password: kauth; Apple/Google: the verified token). `q` is the nonce q of the token (the QR's, or the request's own nonce). */
  async function proofOf(body: Record<string, unknown>, op: string, key: string, q: string): Promise<Secret> {
    const { kind, v, rblob } = body;
    if (kind !== "password" && kind !== "apple" && kind !== "google") return refuse("bad_request");
    if (!isB64(v, 43) || !isB64(rblob, 80) || fromB64u(rblob).length !== 60) return refuse("secret_invalid");
    if (kind === "password") {
      if (!isB64(body.kauth, 43)) return refuse("secret_invalid");
      return { v, kind, check: b64u(await sha256(fromB64u(body.kauth))), rblob };
    }
    if (typeof body.token !== "string") return refuse("bad_request");
    const { sub } = await checkToken(kind as Provider, body.token, await sha(`lbt1|${op}|${q}|${key}`), { allowFetch: false }); // warmFor fetched this provider's keys before the queue
    return { v, kind, check: await sha(`lbt1/id|${appId}|${v}|${kind}:${sub}`), rblob };
  }

  const nameHashOf = (b: Record<string, unknown>) => (isB64(b.nameHash, 43) ? b.nameHash : refuse("bad_request"));

  // ---- routes
  async function create(req: KeyholeRequest, body: Record<string, unknown>, events: TeamEvent[]) {
    const { key, hole, nonce } = await keyholes.signed(req);
    if (hole) return refuse("already_in_entry");
    const nameHash = nameHashOf(body);
    const team = isB64(body.team, 22) ? body.team : refuse("bad_request"); // the device picks it: nameHash, the PBKDF2 salt and the rblob aad all contain it
    if (await get<TeamRec>("team:" + team)) return refuse("bad_request");
    const { rpub } = await takeRAdd(body, key);
    const secret = await proofOf(body, "create", key, nonce);
    const entry = b64u(random(16));
    const at = now();
    const rec: TeamRec = { team, rep: entry, salt: b64u(random(16)), lastActive: Math.floor(at / DAY) * DAY, until: null, dk: { current: 1, items: [await dkc.newItem(team, 1)] }, created: at };
    const member: MemberRec = { entry, team, nameHash, role: "representative", secret: await wrapSecret(team, entry, secret), created: at };
    await store.write({ set: [[rpub, { entry, role: "parent" }], [key, { entry, role: "child" }]], delete: [], put: [["team:" + team, rec], ["member:" + entry, member], [`name:${team}:${nameHash}`, { entry }]] });
    events.push({ type: "team-created", team, member: entry });
    return { team, entry, role: "representative" };
  }

  async function qr(body: Record<string, unknown>) {
    const team = str(body, "team");
    if (!isB64(team, 22) || !isB64(body.invite, 22)) return refuse("bad_request");
    const idHash = b64u(await sha256(fromB64u(body.invite)));
    const rec = await get<TeamRec>("team:" + team);
    const inv = await get<InviteRec>("invite:" + idHash);
    if (!rec || !inv || inv.team !== team) return refuse("invite_invalid");
    await hourly("rateinv:" + idHash, 100);
    const maker = await get<MemberRec>("member:" + inv.member);
    if (!maker || maker.team !== team || maker.role === "member") return refuse("invite_invalid");
    if (rules.inviteNeedsPaid && !writableOf(rec).writable) return refuse("team_not_paid");
    const q = b64u(random(16)), exp = now() + Q_MS;
    await store.write({ set: [], delete: [], put: [["q:" + (await sha(q)), { team, idHash, exp } satisfies QRec]] });
    return { q, exp };
  }

  async function join(req: KeyholeRequest, body: Record<string, unknown>, events: TeamEvent[]) {
    const { key, hole } = await keyholes.signed(req);
    if (hole) return refuse("already_in_entry");
    const team = str(body, "team");
    const found = isB64(team, 22) ? await get<TeamRec>("team:" + team) : undefined;
    if (!found) return refuse("invite_invalid");
    await useQ(team, body.q, true);
    const nameHash = nameHashOf(body);
    if (await get(`name:${team}:${nameHash}`)) return refuse("name_taken");
    const { rpub } = await takeRAdd(body, key);
    const secret = await proofOf(body, "join", key, body.q as string);
    const entry = b64u(random(16));
    const member: MemberRec = { entry, team, nameHash, role: "member", secret: await wrapSecret(team, entry, secret), created: now() };
    if (await get(`name:${team}:${nameHash}`)) return refuse("name_taken");
    await store.write({ set: [[rpub, { entry, role: "parent" }], [key, { entry, role: "child" }]], delete: [], put: [["member:" + entry, member], [`name:${team}:${nameHash}`, { entry }]] });
    await touch(found);
    events.push({ type: "member-joined", team, member: entry });
    return { team, entry, role: "member" };
  }

  async function memberByName(team: string, nameHash: string): Promise<MemberRec | undefined> {
    const n = await get<{ entry: string }>(`name:${team}:${nameHash}`);
    return n && (await get<MemberRec>("member:" + n.entry));
  }

  async function authorizeReplacement(req: KeyholeRequest, body: Record<string, unknown>, events: TeamEvent[]) {
    const c = await ctxOf(req, events);
    const { team, key } = body;
    if (team !== c.team.team) return refuse("not_member");
    // only an absent "key" asks for a self-only link: a null or empty one is a mistake, never an unbound link
    const bound = Object.hasOwn(body, "key");
    if (bound && (typeof key !== "string" || !(await importPub(key)))) return refuse("bad_request");
    const sponsor = await store.keyhole(c.key);
    if (sponsor?.entry !== c.entry || sponsor.role !== "child") return refuse("not_allowed");
    if (bound && await store.keyhole(key as string)) return refuse("already_in_entry");
    const replacement = b64u(random(16));
    const rec: ReplacementRec = { team, entry: c.entry, sponsor: c.key, ...(bound ? { key: key as string } : {}), exp: now() + Q_MS };
    await store.write({ set: [], delete: [], put: [[`replacement:${await sha(replacement)}`, rec]] });
    return { replacement };
  }

  async function liveReplacement(team: string, key: string, id: string): Promise<ReplacementRec> {
    const rec = await get<ReplacementRec>(id);
    if (!rec || rec.team !== team || (rec.key !== undefined && rec.key !== key) || rec.exp <= now()) return refuse("replacement_invalid");
    return rec;
  }

  async function replacementFor(team: string, nameHash: string, key: string, id: string) {
    const rec = await liveReplacement(team, key, id);
    const sponsor = await store.keyhole(rec.sponsor);
    const member = await get<MemberRec>("member:" + rec.entry);
    if (sponsor?.entry !== rec.entry || sponsor.role !== "child" || member?.team !== team ||
        member.nameHash !== nameHash || member.claimed === false || rec.exp <= now()) return refuse("replacement_invalid");
    return member;
  }

  async function recoveryMember(team: string, nameHash: string, key: string, body: Record<string, unknown>, events: TeamEvent[]) {
    if (body.replacement !== undefined) {
      if (body.q !== undefined || !isB64(body.replacement, 22)) return refuse("bad_request");
      const hash = await sha(body.replacement);
      const id = `replacement:${hash}`;
      // 30 requests per reference, counted once a request: a leaked link is no place to guess names
      const rec = await liveReplacement(team, key, id);
      const tries = (await get<{ n: number }>("rateq:" + hash)) ?? { n: 0 };
      if (tries.n >= 30) return refuse("too_many_attempts", Math.ceil((rec.exp - now()) / 1000));
      await store.write({ set: [], delete: [], put: [["rateq:" + hash, { n: tries.n + 1, last: now() }]] });
      const member = await replacementFor(team, nameHash, key, id);
      const current = await runDue(team, events) ? await replacementFor(team, nameHash, key, id) : member;
      return { member: current, nonce: body.replacement, id };
    }
    await useQ(team, body.q, false);
    const found = await memberByName(team, nameHash);
    return { member: found?.claimed === false ? undefined : found, nonce: body.q as string };
  }

  async function recoverBegin(req: KeyholeRequest, body: Record<string, unknown>, events: TeamEvent[]) {
    const { hole, key } = await keyholes.signed(req);
    if (hole) return refuse("already_in_entry");
    const team = str(body, "team");
    const rec = isB64(team, 22) ? await get<TeamRec>("team:" + team) : undefined;
    if (!rec) return refuse("invite_invalid");
    const nameHash = nameHashOf(body);
    const rateKey = `rate:${team}:${nameHash}`;
    // SEC-151: the q (or the reference) is checked first, so a caller with none cannot spend a member's hourly recovery quota
    const { member: m } = await recoveryMember(team, nameHash, key, body, events);
    await hourly(rateKey, 10);
    if (!m) return { kind: "password", v: await sha(`lbt1/fakev|${appId}|${team}|${nameHash}|${rec.salt}`) }; // v is no secret; an unknown name answers like a known one
    const s = await secretOf(m);
    return { kind: s.kind, v: s.v };
  }

  async function recover(req: KeyholeRequest, body: Record<string, unknown>, events: TeamEvent[]) {
    const { key, hole } = await keyholes.signed(req);
    if (hole) return refuse("already_in_entry");
    const team = str(body, "team");
    const found = isB64(team, 22) ? await get<TeamRec>("team:" + team) : undefined;
    if (!found) return refuse("invite_invalid");
    const nameHash = nameHashOf(body);
    const rateKey = `rate:${team}:${nameHash}`;
    const access = await recoveryMember(team, nameHash, key, body, events);
    const rate = await hourly(rateKey, 10);
    const m = access.member;
    let good = false;
    let s: Secret | undefined;
    if (m) {
      s = await secretOf(m);
      try {
        if (s.kind === "password") good = isB64(body.kauth, 43) && same(b64u(await sha256(fromB64u(body.kauth))), s.check);
        // a token whose issuer is not this member's provider can never pass, so it is refused without a look at any keys
        else if (typeof body.token === "string" && warmed.get(body) === s.kind) {
          const { sub } = await checkToken(s.kind, body.token, await sha(`lbt1|recover|${access.nonce}|${key}`), { allowFetch: false });
          good = same(await sha(`lbt1/id|${appId}|${s.v}|${s.kind}:${sub}`), s.check);
        }
      } catch (e) { if (e instanceof TeamError && e.code !== "token_invalid") throw e; good = false; }
    }
    if (!m || !s || !good) { await failed(rateKey, rate); return refuse("recover_failed"); }
    await succeeded(rateKey, rate);
    const keys = await store.keys(m.entry);
    const parent = keys.find((h) => h.role === "parent");
    if (!parent) return refuse("not_member");
    const at = now();
    // SEC-150: a key that an open recovery admitted is never an older key of the next one (it cannot cancel it, nor ride past its hold)
    const recovered = new Set((await openNotes(team, m.entry)).map(([, n]) => n.newKey));
    const note: NoteRec = { team, entry: m.entry, newKey: key, at, olderKeys: keys.filter((h) => h.role !== "parent" && !recovered.has(h.key)).map((h) => h.key) };
    const noteId = `note:${team}:${m.entry}:${at}` + (access.id ? ":" + key : "");
    if (access.id) await replacementFor(team, nameHash, key, access.id);
    await store.write({ set: [], delete: [], put: [[noteId, note]], ...(access.id ? { remove: [access.id] } : {}) });
    await touch(found);
    events.push({ type: "recovered", team, member: m.entry, keys: [] });
    return { entry: m.entry, rpub: parent.key, rblob: s.rblob };
  }

  /** cancel-recovery and rekey: a device key of the entry replaces R by a fresh R' with a new secret record (docs/team.md). */
  async function rekeyWith(req: KeyholeRequest, body: Record<string, unknown>, cancel: boolean, events: TeamEvent[]) {
    const c = await ctxOf(req, events);
    const notes = await openNotes(c.team.team, c.entry);
    const named = notes.some(([, n]) => n.newKey === c.key);
    const older = notes.some(([, n]) => n.olderKeys.includes(c.key));
    if (named || (cancel && !older)) return refuse("not_allowed");
    const hs = await store.keys(c.entry);
    const parent = hs.find((h) => h.role === "parent");
    if (!parent || hs.find((h) => h.key === c.key)?.role !== "child") return refuse("not_allowed");
    const { rpub } = await takeRAdd(body, c.key);
    const secret = await proofOf(body, cancel ? "cancel" : "rekey", c.key, c.nonce);
    const dropKeys = cancel ? notes.map(([, n]) => n.newKey).filter((k) => hs.some((h) => h.key === k)) : [];
    const member: MemberRec = { ...c.member, secret: await wrapSecret(c.team.team, c.entry, secret) };
    await store.write({ set: [[rpub, { entry: c.entry, role: "parent" }]], delete: [parent.key, ...dropKeys], put: [["member:" + c.entry, member]], remove: cancel ? notes.map(([k]) => k) : [] });
    if (cancel) events.push({ type: "recovery-cancelled", team: c.team.team, member: c.entry });
    return { entry: c.entry };
  }

  // ---- 12.9 migration entry (0.27.2)
  const TICKET_MS = 10 * MIN;

  async function migrate(o: { team?: string; members: { nameHash: string; role: TeamRole }[]; writableUntil: number }, events: TeamEvent[]) {
    const team = o.team ?? b64u(random(16));
    if (!isB64(team, 22)) return refuse("bad_request");
    if (!Array.isArray(o.members) || o.members.length === 0 || o.members.length > 10_000) return refuse("bad_request");
    const reps = o.members.filter((m) => m.role === "representative");
    if (reps.length !== 1 || o.members.some((m) => !isB64(m.nameHash, 43) || !["representative", "administrator", "member"].includes(m.role)) || new Set(o.members.map((m) => m.nameHash)).size !== o.members.length) return refuse("bad_request");
    if (!Number.isSafeInteger(o.writableUntil) || o.writableUntil <= now() || o.writableUntil > now() + UNTIL_CAP_MS) return refuse("until_invalid");
    if (await get<TeamRec>("team:" + team)) return refuse("bad_request");
    const at = now();
    const members: MemberRec[] = o.members.map((m) => ({ entry: b64u(random(16)), team, nameHash: m.nameHash, role: m.role, claimed: false as const, created: at }));
    const rep = members.find((m) => m.role === "representative")!;
    const rec: TeamRec = { team, rep: rep.entry, salt: b64u(random(16)), lastActive: Math.floor(at / DAY) * DAY, until: { until: o.writableUntil, source: "migration" }, dk: { current: 1, items: [await dkc.newItem(team, 1)] }, created: at };
    await store.write({ set: [], delete: [], put: [["team:" + team, rec], ...members.flatMap((m): [string, unknown][] => [["member:" + m.entry, m], [`name:${team}:${m.nameHash}`, { entry: m.entry }]])] });
    events.push({ type: "team-created", team, member: rep.entry });
    return { team, members: members.map((m) => ({ nameHash: m.nameHash, member: m.entry })) };
  }

  async function claimTicket(team: string, nameHash: string): Promise<string> {
    if (!isB64(team, 22) || !isB64(nameHash, 43)) return refuse("bad_request");
    const m = await memberByName(team, nameHash);
    if (!m) return refuse("not_member");
    if (m.claimed !== false) return refuse("already_claimed");
    const ticket = b64u(random(16));
    await store.write({ set: [], delete: [], put: [["ticket:" + (await sha(ticket)), { team, member: m.entry, exp: now() + TICKET_MS } satisfies TicketRec]] });
    return ticket;
  }

  /** team/claim: team/join with the ticket in place of q and invite; one write binds the pre-registered member to a new entry (R parent, D child) and spends the ticket. */
  async function claim(req: KeyholeRequest, body: Record<string, unknown>, events: TeamEvent[]) {
    const { key, hole } = await keyholes.signed(req);
    if (hole) return refuse("already_in_entry");
    const team = str(body, "team");
    const found = isB64(team, 22) ? await get<TeamRec>("team:" + team) : undefined;
    if (!found) return refuse("ticket_invalid");
    if (!isB64(body.ticket, 22)) return refuse("bad_request");
    const ticket = body.ticket;
    const tHash = await sha(ticket);
    const rec = await get<TicketRec>("ticket:" + tHash);
    if (!rec || rec.team !== team || rec.exp <= now()) return refuse("ticket_invalid");
    const tries = (await get<{ n: number }>("rateq:" + tHash)) ?? { n: 0 };
    if (tries.n >= 30) return refuse("too_many_attempts", Math.ceil((rec.exp - now()) / 1000));
    await store.write({ set: [], delete: [], put: [["rateq:" + tHash, { n: tries.n + 1, last: now() }]] });
    const nameHash = nameHashOf(body);
    const m = await get<MemberRec>("member:" + rec.member);
    if (!m || m.team !== team || m.nameHash !== nameHash) return refuse("ticket_invalid"); // another member's ticket
    if (m.claimed !== false) return refuse("already_claimed");
    const { rpub } = await takeRAdd(body, key);
    const secret = await proofOf(body, "claim", key, ticket);
    if (!(await store.useOnce("tk:" + tHash, rec.exp))) return refuse("ticket_invalid"); // spent once, atomically
    const claimed: MemberRec = { entry: m.entry, team, nameHash, role: m.role, secret: await wrapSecret(team, m.entry, secret), created: m.created };
    await store.write({ set: [[rpub, { entry: m.entry, role: "parent" }], [key, { entry: m.entry, role: "child" }]], delete: [], put: [["member:" + m.entry, claimed]], remove: ["ticket:" + tHash] });
    await touch(found);
    events.push({ type: "member-claimed", team, member: m.entry });
    return { team, entry: m.entry, role: m.role };
  }

  const mayInvite = (m: MemberRec) => m.role === "administrator" || m.role === "representative";

  async function invite(req: KeyholeRequest, events: TeamEvent[]) {
    const c = await ctxOf(req, events);
    if (!mayInvite(c.member)) return refuse("not_allowed");
    const secret = random(16);
    const id = b64u(await sha256(secret));
    await store.write({ set: [], delete: [], put: [["invite:" + id, { team: c.team.team, member: c.entry, created: now() } satisfies InviteRec]] });
    return { id, team: c.team.team, secret: b64u(secret) };
  }

  async function revoke(req: KeyholeRequest, body: Record<string, unknown>, events: TeamEvent[]) {
    const c = await ctxOf(req, events);
    const id = str(body, "id");
    const inv = await get<InviteRec>("invite:" + id);
    if (!inv || inv.team !== c.team.team) return refuse("invite_invalid");
    if (inv.member !== c.entry && c.member.role !== "representative") return refuse("not_allowed");
    await store.write({ set: [], delete: [], remove: ["invite:" + id] });
    return {};
  }

  async function listInvites(req: KeyholeRequest, events: TeamEvent[]) {
    const c = await ctxOf(req, events);
    if (!mayInvite(c.member)) return refuse("not_allowed");
    const all = (await list<InviteRec>("invite:")).filter(([, i]) => i.team === c.team.team && (c.member.role === "representative" || i.member === c.entry));
    return { invites: all.map(([k, i]) => ({ id: k.slice("invite:".length), member: i.member, created: i.created })) };
  }

  /** The team's member records, found by its name records (every member write and removal keeps the two together), never by a scan of every team's. */
  async function membersOf(team: string): Promise<MemberRec[]> {
    const found = await Promise.all((await list<{ entry: string }>(`name:${team}:`)).map(([, n]) => get<MemberRec>("member:" + n.entry)));
    return found.filter((m): m is MemberRec => m?.team === team);
  }

  async function memberOf(c: Ctx, id: unknown): Promise<MemberRec> {
    const m = typeof id === "string" ? await get<MemberRec>("member:" + id) : undefined;
    return m && m.team === c.team.team ? m : refuse("not_member");
  }

  async function role(req: KeyholeRequest, body: Record<string, unknown>, events: TeamEvent[]) {
    const c = await ctxOf(req, events);
    if (c.member.role !== "representative") return refuse("not_allowed");
    const target = await memberOf(c, body.member);
    const r = body.role;
    if (r !== "representative" && r !== "administrator" && r !== "member") return refuse("bad_request");
    if (target.entry === c.entry || (r === "representative" && target.claimed === false)) return refuse("not_allowed"); // the role goes only to a member with a device key (12.9)
    const put: [string, unknown][] = [["member:" + target.entry, { ...target, role: r }]];
    if (r === "representative") { put.push(["member:" + c.entry, { ...c.member, role: "administrator" }], ["team:" + c.team.team, { ...c.team, rep: target.entry }]); }
    await store.write({ set: [], delete: [], put });
    events.push({ type: "role-changed", team: c.team.team, member: target.entry, role: r });
    if (r === "representative") events.push({ type: "role-changed", team: c.team.team, member: c.entry, role: "administrator" });
    return {};
  }

  async function dropMember(team: string, m: MemberRec, type: "member-removed" | "member-left", events: TeamEvent[]) {
    const keys = await store.keys(m.entry);
    const notes = (await list<NoteRec>(`note:${team}:${m.entry}:`)).map(([k]) => k);
    const rec = await teamRec(team); // read here: ctxOf may just have written lastActive
    // the removal and the duty to rotate go in one write, so a rotation that fails is still owed
    await store.write({ set: [], delete: keys.map((h) => h.key), put: [["team:" + team, { ...rec, dk: { ...rec.dk, rotatePending: true } }]], remove: ["member:" + m.entry, `name:${team}:${m.nameHash}`, ...notes, ...await replacementIds((r) => r.entry === m.entry)] });
    dkc.drop(team);
    events.push({ type, team, member: m.entry, keys: keys.map((h) => h.key) });
  }

  async function remove(req: KeyholeRequest, body: Record<string, unknown>, events: TeamEvent[]) {
    const c = await ctxOf(req, events);
    const target = await memberOf(c, body.member);
    if (target.entry === c.entry) return refuse("not_allowed");
    const ok = c.member.role === "representative" || (c.member.role === "administrator" && target.role === "member");
    if (!ok) return refuse("not_allowed");
    await dropMember(c.team.team, target, "member-removed", events);
    return c.team.team;
  }

  async function leave(req: KeyholeRequest, events: TeamEvent[]) {
    const c = await ctxOf(req, events);
    if (c.member.role === "representative") {
      const others = (await membersOf(c.team.team)).filter((m) => m.entry !== c.entry);
      if (others.length) return refuse("last_representative");
      await deleteTeam(c.team.team, events); // the last member leaves: the team ends
      return { deleted: true };
    }
    await dropMember(c.team.team, c.member, "member-left", events);
    return { rotate: c.team.team };
  }

  const replacementIds = async (matches: (rec: ReplacementRec) => boolean) =>
    (await list<ReplacementRec>("replacement:")).filter(([, rec]) => matches(rec)).map(([key]) => key);

  /** The team ends: the team record, every member and entry, invites, notes, counters and the wrapped data keys go in one write (docs/team.md "Ending"). */
  async function deleteTeam(teamId: string, events: TeamEvent[]): Promise<void> {
    const names = await list<{ entry: string }>(`name:${teamId}:`);
    const keys: string[] = [];
    for (const [, n] of names) keys.push(...(await store.keys(n.entry)).map((h) => h.key));
    const invites = (await list<InviteRec>("invite:")).filter(([, i]) => i.team === teamId).map(([k]) => k);
    const qs = (await list<QRec>("q:")).filter(([, q]) => q.team === teamId).map(([k]) => k);
    const tickets = (await list<TicketRec>("ticket:")).filter(([, x]) => x.team === teamId).map(([k]) => k);
    const rest = [...(await list<unknown>(`note:${teamId}:`)), ...(await list<unknown>(`rate:${teamId}:`)), ...tickets.map((k) => [k])].map(([k]) => k);
    rest.push(...await replacementIds((r) => r.team === teamId));
    await store.write({ set: [], delete: keys, remove: ["team:" + teamId, ...names.flatMap(([k, n]) => [k, "member:" + n.entry]), ...invites, ...invites.map((k) => "rateinv:" + k.slice("invite:".length)), ...qs, ...rest] });
    dkc.drop(teamId);
    events.push({ type: "team-deleted", team: teamId, keys });
  }

  async function deleteRoute(req: KeyholeRequest, events: TeamEvent[]) {
    const c = await ctxOf(req, events);
    if (c.member.role !== "representative") return refuse("not_allowed");
    await deleteTeam(c.team.team, events);
    return { deleted: true };
  }

  /** The rotation a removal owes, unless another call has made it since; true when this one rotated. */
  async function rotateIfPresent(team: string): Promise<boolean> {
    try { return await rotateIfDue(team); }
    catch (error) {
      if (error instanceof TeamError && error.code === "not_member" && !(await get<TeamRec>("team:" + team))) return false;
      throw error;
    }
  }

  async function untilRoute(req: KeyholeRequest, body: Record<string, unknown>, events: TeamEvent[]) {
    const c = await ctxOf(req, events);
    if (c.member.role !== "representative") return refuse("until_signer");
    const { until, issued, signer, s } = body;
    if (typeof until !== "number" || !Number.isSafeInteger(until) || typeof issued !== "number" || !Number.isSafeInteger(issued) || typeof signer !== "string" || typeof s !== "string") return refuse("bad_request");
    if (signer !== c.key) return refuse("until_invalid");
    const text = ["lbk1", "until", appId, c.team.team, String(until), String(issued), signer].join("\n");
    if (!(await verifies(signer, text, s)) || Math.abs(issued - now()) > UNTIL_SKEW_MS || until > issued + UNTIL_CAP_MS) return refuse("until_invalid");
    const kept = c.team.until;
    if (!kept || until > kept.until) {
      const cur = (await get<TeamRec>("team:" + c.team.team))!;
      if (!cur.until || until > cur.until.until) await store.write({ set: [], delete: [], put: [["team:" + cur.team, { ...cur, until: { until, issued, signer, s } }]] });
      events.push({ type: "until-written", team: c.team.team, until });
    }
    const t = (await get<TeamRec>("team:" + c.team.team))!;
    return { until: t.until!.until, writable: writableOf(t).writable };
  }

  async function grantUntil(team: string, until: number, events: TeamEvent[]) {
    if (!isB64(team, 22)) return refuse("bad_request");
    const t = await teamRec(team);
    if (!Number.isSafeInteger(until) || until <= now() || until > now() + UNTIL_CAP_MS) return refuse("until_invalid");
    if (!t.until || until > t.until.until) {
      await store.write({ set: [], delete: [], put: [["team:" + team, { ...t, until: { until, source: "migration" } }]] });
      events.push({ type: "until-written", team, until });
    }
    const cur = await teamRec(team);
    return { until: cur.until!.until, writable: writableOf(cur).writable };
  }

  async function me(req: KeyholeRequest, events: TeamEvent[]) {
    const c = await ctxOf(req, events);
    const t = c.team;
    const reps = (await store.keys(t.rep)).filter((h) => h.role === "child").map((h) => h.key);
    const members = mayInvite(c.member) ? (await membersOf(t.team)).map((m) => ({ member: m.entry, role: m.role, claimed: m.claimed !== false })) : undefined;
    return { team: t.team, entry: c.entry, role: c.member.role, until: t.until, ...writableOf(t), representativeKeys: reps, ...(members ? { members } : {}) };
  }

  /** SEC-151: the caller is checked and the keys are read in one step of the queue, so a member removed in between never gets the key the removal rotates to. A due rotation runs inside that step. */
  async function keyRoute(req: KeyholeRequest) {
    // the answer holds raw data keys: an https server gives them only over TLS
    const proto = headerValue(req.headers, "x-forwarded-proto")?.split(",")[0]!.trim().toLowerCase();
    if (origin.startsWith("https:") && proto !== "https" && (proto !== undefined || (req.url !== undefined && req.tls !== true && !/^https:\/\//i.test(req.url)))) refuse("bad_request");
    return membership(async (events) => {
      const c = await ctxOf(req, events);
      const team = c.team.team;
      return dkc.withDataKeyHeld(team, ({ keys }) => ({ keys: [...keys].sort((a, b) => a[0] - b[0]).map(([n, k]) => ({ n, key: b64u(k) })) }), (n) => events.push({ type: "key-rotated", team, n }));
    });
  }

  async function rewrapAll(from: string, to: string) {
    let rewrapped = 0, remaining = 0;
    for (const [k, m] of await list<MemberRec>("member:")) {
      if (m.secret?.keyName !== from) continue;
      // the window is asked outside the queue; the record is read again where it is written, so a remove, role, rekey or delete meanwhile stands
      const plain = await win.unwrap(from, fromB64u(m.secret.blob), memberAad(m.team, m.entry));
      let blob: string;
      try { blob = b64u(await win.wrap(to, plain, memberAad(m.team, m.entry))); } finally { zero(plain); }
      await membership(async () => {
        const cur = await get<MemberRec>(k);
        if (cur?.secret?.keyName !== from || cur.secret.blob !== m.secret!.blob) return;
        await store.write({ set: [], delete: [], put: [[k, { ...cur, secret: { keyName: to, blob } }]] });
        rewrapped++;
      });
    }
    for (const [, t] of await list<TeamRec>("team:")) rewrapped += await dkc.rewrap(t.team, from, to);
    for (const [, m] of await list<MemberRec>("member:")) if (m.secret?.keyName === from) remaining++;
    for (const [, t] of await list<TeamRec>("team:")) remaining += t.dk.items.filter((i) => i.keyName === from).length;
    return { rewrapped, remaining };
  }

  async function sweep() {
    let rotated = 0, executed = 0, dropped = 0, deleted = 0;
    for (const [, { team }] of await list<TeamRec>("team:")) {
      const due = await membership(async (events) => {
        const t = await get<TeamRec>("team:" + team);
        if (!t) return false;
        if (now() - Math.max(t.lastActive, t.until?.until ?? 0) > rules.inactiveDays * DAY) {
          await deleteTeam(team, events);
          deleted++;
          return false;
        }
        executed += await runDue(team, events);
        return dkc.due(t.dk);
      });
      if (due && await rotateIfPresent(team)) rotated++;
    }
    const stale = (last: number) => now() - last >= DAY; // counters live at most 24 h after the last attempt
    await membership(async () => { // one turn: a counter rewritten between the read and the removal would be lost
      const old = [
        ...(await list<QRec>("q:")).filter(([, q]) => q.exp <= now()).map(([k]) => k),
        ...await replacementIds((r) => r.exp <= now()),
        ...(await list<TicketRec>("ticket:")).filter(([, x]) => x.exp <= now()).map(([k]) => k),
        ...(await list<NoteRec>("note:")).filter(([, n]) => n.at + NOTE_MS <= now()).map(([k]) => k),
        ...(await list<RateRec>("rate")).filter(([, r]) => stale(r.last ?? 0) && (r.lockUntil ?? 0) <= now()).map(([k]) => k),
      ];
      if (old.length) { await store.write({ set: [], delete: [], remove: old }); dropped = old.length; }
    });
    return { rotated, executed, dropped, deleted };
  }

  // ---- keys/* inside team entries (docs/team.md): the rules first, then section 11 unchanged
  async function keysRoute(req: KeyholeRequest): Promise<Response> {
    const events: TeamEvent[] = [];
    const teamPolicy: KeyholePolicy = async (route, { key, hole }, body) => {
      // SEC-290: no keys route moves a key out of a team entry, and leave never removes the entry's parent (R)
      const inTeam = async (h: typeof hole) => !!h && !!(await get<MemberRec>("member:" + h.entry));
      if (route === "leave" && hole?.role === "parent" && await inTeam(hole)) return json(403, { error: "team_entry" });
      if (route === "accept" || route === "admit") {
        const add = readAdd(body); // first: a malformed body stays bad_request
        if (await inTeam(hole) || (route === "admit" && await inTeam(await store.keyhole(add.key)))) return json(403, { error: "team_entry" });
      }
      if (route === "accept") {
        const { role, signer } = readAdd(body);
        const into = await store.keyhole(signer);
        const target = into && await get<MemberRec>("member:" + into.entry);
        if (target && (role !== "child" || hole)) return json(403, { error: "team_entry" });
        if (target) {
          // SEC-150: only the key a recovery of this entry named, once; R's signature alone admits nothing
          const named = (await openNotes(target.team, target.entry)).find(([, n]) => n.newKey === key && !n.accepted);
          if (!named) return json(403, { error: "team_entry" });
          // spent only once the admission succeeded (a retry after a refused add, clock or replay window, still works), and in the same turn of the queue (1.79)
          const [id] = named;
          return async () => { const cur = await get<NoteRec>(id); if (cur) await store.write({ set: [], delete: [], put: [[id, { ...cur, accepted: true }]] }); };
        }
      }
      if (!hole || !["admit", "recovery", "recover", "others"].includes(route)) return undefined;
      const member = await get<MemberRec>("member:" + hole.entry);
      if (!member) return undefined;
      if (route !== "others") return json(403, { error: "team_entry" });
      if (hole.role !== "parent") return undefined; // the ordinary operation rejects a child
      const notes = await openNotes(member.team, member.entry);
      if (!notes.length) return undefined;
      await runDue(member.team, events);
      const active = await get<TeamRec>("team:" + member.team);
      if (active) await touch(active);
      const current = await openNotes(member.team, member.entry);
      const next = current.sort((a, b) => b[1].at - a[1].at)[0];
      if (!next) return undefined;
      const [id, note] = next;
      await store.write({ set: [], delete: [], put: [[id, { ...note, pendingOthers: note.pendingOthers ?? { at: now() } }]] });
      return json(200, { removed: 0, pending: true, executeAt: note.at + holdMs });
    };
    const response = await keyholes.handle(req, teamPolicy);
    await emit(...events);
    return response;
  }

  const json = (status: number, body: unknown, extra: Record<string, string> = {}) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...extra } });

  async function handle(req: KeyholeRequest): Promise<Response> {
    try {
      const route = req.method.toUpperCase() === "POST" ? ROUTE.exec(req.path.split("?")[0]!)?.[1] : undefined;
      if (!route) return refuse("not_found");
      if (route.startsWith("keys/")) return await keysRoute(req);
      const body = parseBody(req);
      const r = route.slice(5);
      if (["create", "join", "claim", "recover", "cancel-recovery", "rekey"].includes(r)) await warmFor(r, body);
      switch (r) {
        case "create": return json(200, await membership((events) => create(req, body, events)));
        case "claim": return json(200, await membership((events) => claim(req, body, events)));
        case "qr": return json(200, await membership(() => qr(body)));
        case "join": return json(200, await membership((events) => join(req, body, events)));
        case "recover/authorize": return json(200, await membership((events) => authorizeReplacement(req, body, events)));
        case "recover/begin": return json(200, await membership((events) => recoverBegin(req, body, events)));
        case "recover": return json(200, await membership((events) => recover(req, body, events)));
        case "cancel-recovery": return json(200, await membership((events) => rekeyWith(req, body, true, events)));
        case "rekey": return json(200, await membership((events) => rekeyWith(req, body, false, events)));
        case "invite": return json(200, await membership((events) => invite(req, events)));
        case "invite/revoke": return json(200, await membership((events) => revoke(req, body, events)));
        case "invite/list": return json(200, await membership((events) => listInvites(req, events)));
        case "role": return json(200, await membership((events) => role(req, body, events)));
        case "remove": {
          const team = await membership((events) => remove(req, body, events));
          await rotateIfPresent(team).catch(() => undefined); // the removal stands; rotatePending keeps the rotation owed
          return json(200, {});
        }
        case "leave": {
          const result = await membership((events) => leave(req, events));
          if (!result.rotate) return json(200, { deleted: true });
          await rotateIfPresent(result.rotate).catch(() => undefined);
          return json(200, {});
        }
        case "delete": return json(200, await membership((events) => deleteRoute(req, events)));
        case "until": return json(200, await membership((events) => untilRoute(req, body, events)));
        case "me": return json(200, await membership((events) => me(req, events)));
        case "key": return json(200, await keyRoute(req));
        default: return refuse("not_found");
      }
    } catch (e) {
      if (e instanceof TeamError) return json(e.status, { error: e.code }, e.retryAfter === undefined ? {} : { "retry-after": String(e.retryAfter) });
      if (e instanceof KeyholeError) return json(e.status, e.body());
      return json(500, { error: "internal" });
    }
  }

  async function verify(req: KeyholeRequest) {
    return membership(async (events) => {
      const c = await ctxOf(req, events);
      const t = c.team;
      return { team: t.team, entry: c.entry, role: c.member.role, key: c.key, ...writableOf(t) };
    });
  }

  const nameHash = async (team: string, name: string): Promise<string> => {
    const n = normName(name);
    if (n === null) throw new TeamError("name_invalid");
    return sha("lbt1/name|" + appId + "|" + team + "|" + n);
  };

  return { handle, verify, withDataKey, keyVersions, grantUntil: (team, until) => membership((events) => grantUntil(team, until, events)), seal, open, reseal, rotate, retire, rewrapAll, sweep, nameHash, migrate: (o) => membership((events) => migrate(o, events)), claimTicket: (team, name) => membership(() => claimTicket(team, name)) };
}
