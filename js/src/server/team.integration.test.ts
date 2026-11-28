// The browser part's TeamDevice talks to the real createTeams: the two parts were built apart from docs/team.md, so this is where a field name or an order that differs would show.
import { test } from "node:test";
import assert from "node:assert/strict";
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
