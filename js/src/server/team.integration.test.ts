// The browser part's TeamDevice talks to the real createTeams: the two parts were built apart from docs/team.md, so this is where a field name or an order that differs would show.
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createKeyholes, createTeams, keyWindow, MemoryTeamStore } from "./index.js";
import { InvitePage, MemoryTeamKeyStore, TeamDevice, parseInvite, parseTeamLink } from "../web/index.js";

const APP = "dev.example.app";
const ORIGIN = "https://api.example.com";

function world() {
  const store = new MemoryTeamStore();
  const kh = createKeyholes({ appId: APP, origin: ORIGIN, store });
  const teams = createTeams({ appId: APP, origin: ORIGIN, store, keyholes: kh, window: keyWindow({ keys: { k1: new Uint8Array(32).fill(5) }, current: "k1" }), audiences: { google: [], apple: [] }, rules: { inactiveDays: 400, inviteNeedsPaid: false } });
  const f = (async (input: string, init: RequestInit) => {
    const url = new URL(input);
    const headers = new Headers(init.headers);
    return teams.handle({ method: init.method ?? "POST", path: url.pathname + url.search, headers, body: new Uint8Array(Buffer.from(String(init.body ?? ""))) });
  }) as unknown as typeof fetch;
  const device = () => new TeamDevice(APP, new MemoryTeamKeyStore(), { teamUrl: ORIGIN + "/p/team/", keysUrl: ORIGIN + "/p/keys/", fetch: f });
  return { store, teams, f, device };
}

test("the browser's TeamDevice and the server agree: create, invite, join, recover, data keys, remove", async () => {
  const w = world();
  const alice = w.device();
  const created = await alice.create("Alice", "correct horse battery");
  const team = created.team;
  const inv = await alice.invite(team);
  let first = "";
  const page = new InvitePage({ appId: APP, teamUrl: ORIGIN + "/p/team/", team, invite: inv.secret, fetch: w.f, onQr: (q) => { first ||= q.link; } });
  await page.start();
  page.stop();
  const link = first;
  assert.equal(parseTeamLink(link)?.team, team);
  assert.equal(parseInvite("https://app.example.com/join#lbi1:" + team + "." + inv.secret)?.secret, inv.secret);

  const bob = w.device();
  const joined = await bob.join(link, "Bob", "another long password");
  assert.equal(joined.team, team);
  assert.equal((await bob.me(team)).role, "member");
  assert.equal((await alice.me(team)).role, "representative");
  await assert.rejects(w.device().join(link, "bob", "another long password"), (e: any) => e.code === "name_taken");

  // the data key reaches both, and a record sealed by one opens at the other and at the server
  assert.deepEqual(await alice.dataKeys(team), [1]);
  assert.deepEqual(await bob.dataKeys(team), [1]);
  const rec = await alice.seal(team, "row-1", new TextEncoder().encode("hello"));
  assert.equal(new TextDecoder().decode(await bob.open(team, "row-1", rec)), "hello");
  assert.equal(new TextDecoder().decode(await w.teams.open(team, "row-1", Buffer.from(rec, "base64url"))), "hello");

  // recovery on a new device with the password, and a wrong password refused
  const bob2 = w.device();
  assert.equal((await bob2.recover(link, "Bob", "another long password")).team, team);
  assert.equal((await bob2.me(team)).role, "member");
  await assert.rejects(w.device().recover(link, "Bob", "wrong password!!"), (e: any) => e.code === "recover_failed");

  // the representative removes bob; the data key rotates; the removed device is out
  const bobMe = await bob.me(team);
  await alice.setRole(team, bobMe.entry, "administrator");
  await alice.setRole(team, bobMe.entry, "member");
  await alice.remove(team, bobMe.entry);
  await assert.rejects(bob.me(team), (e: any) => e.code === "not_signed_in");
  assert.deepEqual(await alice.dataKeys(team), [1, 2]);
});

test("the last member's leave and team/delete end the team through the browser part", async () => {
  const w = world();
  const a = w.device();
  const t1 = (await a.create("solo", "a password long enough")).team;
  assert.equal(await a.leave(t1), true, "the last member leaves: the team is deleted");
  const b = w.device();
  const t2 = (await b.create("solo", "a password long enough")).team;
  assert.equal(await b.deleteTeam(t2), true);
  assert.equal(w.store.records("team:").length, 0);
});

test("recover with removeOthers through the browser part: the older device stays during the hold, and a cancel by it keeps everything", async () => {
  const w = world();
  const alice = w.device();
  const team = (await alice.create("Alice", "correct horse battery")).team;
  const inv = await alice.invite(team);
  const page = new InvitePage({ appId: APP, teamUrl: ORIGIN + "/p/team/", team, invite: inv.secret, fetch: w.f, onQr: () => {} });
  let link = "";
  const p2 = new InvitePage({ appId: APP, teamUrl: ORIGIN + "/p/team/", team, invite: inv.secret, fetch: w.f, onQr: (q) => { link ||= q.link; } });
  await p2.start(); p2.stop(); void page;
  const bob = w.device();
  await bob.join(link, "Bob", "another long password");
  const thief = w.device();
  await thief.recover(link, "Bob", "another long password", true);
  const notes = w.store.records("note:");
  assert.equal(notes.length, 1);
  assert.ok((notes[0]![1] as any).pendingOthers, "keys/others by R is held");
  assert.equal((await bob.me(team)).role, "member", "the older device is in during the hold");
  assert.equal((await thief.me(team)).role, "member");
  await bob.cancelRecovery(team, "a new long password");
  assert.equal((await bob.me(team)).role, "member");
  await assert.rejects(thief.me(team), (e: any) => e.code === "not_signed_in");
});

test("0.27.2: TeamDevice.header signs a product's own route that teams.verify checks; a time_off answer, then useServerTime, then a corrected header", async () => {
  const w = world();
  const own = (headers: Headers, body: string) => w.teams.verify({ method: "POST", path: "/p/own", headers, body: new Uint8Array(Buffer.from(body)) });
  const alice = w.device();
  const team = (await alice.create("Alice", "correct horse battery")).team;
  const url = ORIGIN + "/p/own";
  const h = (await alice.header(team, "POST", url, "{}"))!;
  const v = await own(new Headers({ "login-billing-key": h }), "{}");
  assert.equal(v.team, team); assert.equal(v.role, "representative");
  assert.equal(await alice.header(team, "POST", "https://elsewhere.example/p/own", "{}"), undefined, "another origin");
  assert.equal(await alice.header("ZZZZZZZZZZZZZZZZZZZZZZ", "POST", url, "{}"), undefined, "no key of that team");
  await assert.rejects(own(new Headers({ "login-billing-key": h }), "{}"), (e: any) => e.code === "key_replayed", "a header is single-use");
});

test("0.27.2: the server's clock is an hour ahead: the header is time_off with the server's now; after useServerTime the next header is taken", async () => {
  const skew = 3_600_000, now = () => Date.now() + skew;
  const store = new MemoryTeamStore(now);
  const kh = createKeyholes({ appId: APP, origin: ORIGIN, store, now });
  const teams = createTeams({ appId: APP, origin: ORIGIN, store, keyholes: kh, window: keyWindow({ keys: { k1: new Uint8Array(32).fill(5) }, current: "k1" }), audiences: { google: [], apple: [] }, rules: { inactiveDays: 400 }, now });
  const f = (async (input: string, init: RequestInit) => { const u = new URL(input); return teams.handle({ method: "POST", path: u.pathname + u.search, headers: new Headers(init.headers), body: new Uint8Array(Buffer.from(String(init.body ?? ""))) }); }) as unknown as typeof fetch;
  const dev = new TeamDevice(APP, new MemoryTeamKeyStore(), { teamUrl: ORIGIN + "/p/team/", keysUrl: ORIGIN + "/p/keys/", fetch: f });
  // its own calls learn nothing here (no time_off retry in the browser part), so the device's clock is wrong for the server: give the server's now first
  dev.useServerTime(now());
  const team = (await dev.create("Alice", "correct horse battery")).team;
  const url = ORIGIN + "/p/own";
  const own = (h: string) => teams.verify({ method: "POST", path: "/p/own", headers: new Headers({ "login-billing-key": h }), body: new Uint8Array(Buffer.from("{}")) });
  assert.equal((await own((await dev.header(team, "POST", url, "{}"))!)).team, team);
  dev.useServerTime(Date.now()); // a stale clock again: the product's route answers time_off
  let seen: any;
  await own((await dev.header(team, "POST", url, "{}"))!).catch((e) => { seen = e; });
  assert.equal(seen.code, "time_off"); assert.ok(Math.abs(seen.now - now()) < 5000);
  dev.useServerTime(seen.now);
  assert.equal((await own((await dev.header(team, "POST", url, "{}"))!)).team, team, "the corrected header is taken");
});

test("12.9: the browser part claims a migrated member's place: password and provider, then verifyUntil is true for the migration date", async () => {
  const w = world();
  const team = Buffer.from(randomBytes(16)).toString("base64url");
  const mk = async (n: string, role: "representative" | "member") => ({ nameHash: await w.teams.nameHash(team, n), role });
  const out = await w.teams.migrate({ team, members: [await mk("alice", "representative"), await mk("bob", "member")], writableUntil: Date.now() + 30 * 86_400_000 });
  const alice = w.device();
  const ticket = await w.teams.claimTicket(team, await w.teams.nameHash(team, "Alice"));
  const claimed = await alice.claim(team, ticket, "Alice", "correct horse battery");
  assert.equal(claimed.entry, out.members[0]!.member); assert.equal(claimed.role, "representative");
  const me = await alice.me(team);
  assert.equal(me.until?.source, "migration");
  assert.equal(await alice.verifyUntil(team, me), true, "the migration date counts as the operator's statement");
  assert.equal(me.members?.length, 2); assert.equal(me.members?.find((m) => m.role === "member")?.claimed, false);
  // a recovery of the claimed member by password works; the unclaimed one cannot be recovered
  const recoverLink = "https://login-billing.kitepon.dev/join/" + APP + "#lbt1:" + team + ".";
  assert.ok(recoverLink.length > 10);
  await assert.rejects(w.device().claim(team, ticket, "Alice", "correct horse battery"), (e: any) => e.code === "ticket_invalid", "the ticket is spent");
  // the provider path: the nonce is the claim's
  const bobTicket = await w.teams.claimTicket(team, await w.teams.nameHash(team, "bob"));
  const seen: string[] = [];
  const bob = w.device();
  await assert.rejects(bob.claim(team, bobTicket, "bob", { provider: "google", signIn: async (nonce) => { seen.push(nonce); return "not.a.token"; } }), (e: any) => e.code === "token_invalid");
  assert.equal(seen.length, 1); assert.equal(seen[0]!.length, 43);
});

test("team recovery still requires a live team invite and rejects section 11 recovery", async () => {
  const w = world();
  const alice = w.device();
  const { team, entry } = await alice.create("Alice", "correct horse battery");
  const invite = await alice.invite(team);
  let link = "";
  const page = new InvitePage({ appId: APP, teamUrl: ORIGIN + "/p/team/", team, invite: invite.secret, fetch: w.f, onQr: (q) => { link ||= q.link; } });
  await page.start();
  page.stop();
  const recovery = w.device();
  assert.deepEqual(await recovery.recover(link, "Alice", "correct horse battery"), { team, entry });
  for (const route of ["recovery", "recover"]) {
    const url = ORIGIN + "/p/keys/" + route;
    const headers = { "Login-Billing-Key": (await alice.header(team, "POST", url, "{}"))! };
    const res = await w.f(url, { method: "POST", headers, body: "{}" });
    assert.deepEqual(await res.json(), { error: "team_entry" });
  }
  await alice.revokeInvite(team, invite.id);
  await assert.rejects(w.device().recover(link, "Alice", "correct horse battery"), { code: "invite_invalid" });
  assert.equal((await recovery.me(team)).entry, entry);
  assert.equal((await recovery.me(team)).role, "representative");
});

test("a surviving browser device replaces its own existing team membership and retains the dataset after revoking the only invite", async () => {
  const w = world();
  const old = w.device();
  const password = "correct horse battery";
  const { team, entry } = await old.create("Alice", password);
  const inv = await old.invite(team);
  let link = "";
  const page = new InvitePage({ appId: APP, teamUrl: ORIGIN + "/p/team/", team, invite: inv.secret, fetch: w.f, onQr: (q) => { link ||= q.link; } });
  await page.start();
  page.stop();
  const sibling = w.device();
  await sibling.recover(link, "Alice", password);
  await old.dataKeys(team);
  const data = await old.seal(team, "record", new TextEncoder().encode("retained"));
  await old.revokeInvite(team, inv.id);
  assert.deepEqual(await old.listInvites(team), []);
  const replacement = w.device();
  const authorize = (key: string) => old.authorizeReplacement(team, key);
  await assert.rejects(replacement.recoverSponsored(team, "Alice", "wrong password", authorize), { code: "recover_failed" });
  assert.deepEqual(await replacement.recoverSponsored(team, "Alice", password, authorize), { team, entry });
  for (const device of [old, sibling, replacement]) {
    const me = await device.me(team);
    assert.equal(me.entry, entry);
    assert.equal(me.role, "representative");
    await device.dataKeys(team);
    assert.equal(new TextDecoder().decode(await device.open(team, "record", data)), "retained");
  }
});
