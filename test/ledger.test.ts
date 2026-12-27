import assert from "node:assert/strict";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { test } from "node:test";
import type { Act } from "../src/decoys.ts";
import { Ledger, type Sql, type Visit } from "../src/ledger.ts";
import { HOUR, type Signal } from "../src/rules.ts";

const DAY = 24 * HOUR;
const SHOP = "shop.example";
const BLOG = "blog.example";

/** A real ledger on a real (in-memory) database, with a clock we control. */
function setup() {
  const db = new DatabaseSync(":memory:");
  const sql: Sql = (query, ...values) => db.prepare(query).all(...(values as SQLInputValue[])) as never;
  const clock = { now: 1_800_000_000_000 };
  return { ledger: new Ledger(sql, () => clock.now), clock, sql };
}
const from = (ip: string, agent = "curl/8"): Visit => ({ ip, agent, country: "NL", network: "Example Hosting" });
const act = (signal: Signal, extra: Partial<Act> = {}): Act => ({
  inside: { signal: "bait_used", note: "Used the stolen key", view: "api_customers", loot: 50 },
  outside: { signal, note: "Looked around", view: "login" },
  ...extra,
});
const THIEF = from("203.0.113.9");
const VISITOR = from("198.51.100.7", "Mozilla/5.0 (iPhone)");
const entry = async (ledger: Ledger, visit: Visit, host = SHOP, path = "/form") => (await ledger.enter(visit.ip, host, path, true)).entry;

test("each intruder gets their own marked key and keeps it, on every site", async () => {
  const { ledger } = setup();
  const { bait } = await ledger.step(THIEF, SHOP, act("probe"));
  assert.match(bait, /^[0-9a-f]{32}$/);
  assert.equal((await ledger.step(THIEF, BLOG, act("probe"))).bait, bait);
  assert.notEqual((await ledger.step(VISITOR, SHOP, act("probe"))).bait, bait);
});

test("a marked key lets the thief into the fake area; a made-up key does not", async () => {
  const { ledger } = setup();
  const { bait } = await ledger.step(THIEF, SHOP, act("bait_taken"));
  const tryKey = async (proof: string) => (await ledger.step(THIEF, SHOP, act("probe", { proof }))).inside;
  assert.equal(await tryKey("f".repeat(32)), false);
  assert.equal(await tryKey(bait), true);
  assert.equal(await tryKey(bait.slice(0, 10)), true, "as the fake password");
  assert.equal(await tryKey(bait.slice(-10)), true, "as the hidden note");
});

test("a key stolen on one site and used from another address is recognised", async () => {
  const { ledger } = setup();
  const { bait } = await ledger.step(THIEF, SHOP, act("bait_taken"));
  await ledger.step(from("192.0.2.44"), BLOG, act("probe", { proof: bait }));
  const friend = ledger.report().intruders.find((i) => i.ip === "192.0.2.44")!;
  assert.match(friend.trail[0].note, /given to a different address/);
  assert.equal(friend.trail[0].site, BLOG);
});

test("an attack on one site blocks the attacker on all of them", async () => {
  const { ledger } = setup();
  assert.equal(await entry(ledger, THIEF, BLOG), "ok");
  const { bait } = await ledger.step(THIEF, SHOP, act("bait_taken"));
  await ledger.step(THIEF, SHOP, act("probe", { proof: bait }));
  assert.equal(await entry(ledger, THIEF, SHOP), "blocked");
  assert.equal(await entry(ledger, THIEF, BLOG), "blocked");
  assert.equal(await entry(ledger, VISITOR, SHOP), "ok");
});

test("a block ends by itself, and the next one lasts longer", async () => {
  const { ledger, clock } = setup();
  for (let i = 0; i < 3; i++) await ledger.note(THIEF, SHOP, "attack", `Try ${i}`);
  clock.now += HOUR - 1;
  assert.equal(await entry(ledger, THIEF), "blocked");
  clock.now += 2;
  assert.equal(await entry(ledger, THIEF), "ok");
  for (let i = 0; i < 3; i++) await ledger.note(THIEF, SHOP, "attack", `Again ${i}`);
  clock.now += 5 * HOUR;
  assert.equal(await entry(ledger, THIEF), "blocked");
});

test("one burst of attacks counts as one block, not fifty", async () => {
  const { ledger, clock } = setup();
  for (let i = 0; i < 50; i++) await ledger.note(THIEF, SHOP, "attack", `Try ${i}`);
  clock.now += HOUR + 1;
  assert.equal(await entry(ledger, THIEF), "ok");
});

test("thirty wrong sign-ins close that one address to them for the hour, not the rest of the site", async () => {
  const { ledger, clock } = setup();
  for (let i = 0; i < 29; i++) await ledger.refused(VISITOR, SHOP, "/login");
  assert.equal(await entry(ledger, VISITOR, SHOP, "/login"), "ok");
  await ledger.refused(VISITOR, SHOP, "/login");
  assert.equal(await entry(ledger, VISITOR, SHOP, "/login"), "guessed_out");
  assert.equal(await entry(ledger, VISITOR, SHOP, "/form"), "ok");
  assert.equal(await entry(ledger, VISITOR, BLOG, "/login"), "ok");
  assert.equal(await entry(ledger, THIEF, SHOP, "/login"), "ok");
  clock.now += HOUR + 1;
  assert.equal(await entry(ledger, VISITOR, SHOP, "/login"), "ok");
});

test("one wrong password is nobody's business; a hundred across sites is an attack", async () => {
  const { ledger } = setup();
  for (let i = 0; i < 9; i++) await ledger.refused(VISITOR, SHOP, "/login");
  assert.equal(ledger.report().intruders.length, 0);
  for (let i = 0; i < 100; i++) await ledger.refused(THIEF, i % 2 ? SHOP : BLOG, `/login${i % 7}`);
  assert.equal(await entry(ledger, THIEF), "blocked");
  assert.match(ledger.report().intruders[0].trail[0].note, /^Got a sign-in wrong 10 times/);
});

test("the owner can lock one site: nothing can be sent there until it's unlocked", async () => {
  const { ledger } = setup();
  ledger.lock(SHOP, true);
  assert.equal(await entry(ledger, VISITOR, SHOP), "locked");
  assert.equal(await entry(ledger, VISITOR, BLOG), "ok");
  ledger.lock(SHOP, false);
  assert.equal(await entry(ledger, VISITOR, SHOP), "ok");
});

test("unblocking someone gives them a clean slate", async () => {
  const { ledger } = setup();
  for (let i = 0; i < 3; i++) await ledger.note(THIEF, SHOP, "attack", `Try ${i}`);
  ledger.unblock(ledger.report().intruders[0].id);
  assert.equal(await entry(ledger, THIEF), "ok");
  await ledger.note(THIEF, SHOP, "attack", "One more");
  assert.equal(await entry(ledger, THIEF), "ok", "old points are forgiven too");
});

test("the report tells the story: who, where, how far, in order", async () => {
  const { ledger, clock } = setup();
  const { bait } = await ledger.step(THIEF, SHOP, act("bait_taken"));
  clock.now += 1000;
  await ledger.step(THIEF, BLOG, act("probe", { proof: bait }));
  await ledger.note(from("192.0.2.1", "sqlmap/1.8"), BLOG, "tool", "Used a hacking tool");
  const { intruders, totals } = ledger.report();
  assert.equal(intruders[0].ip, THIEF.ip, "the deepest comes first");
  assert.deepEqual(intruders[0].trail.map((t) => [t.site, t.signal]), [[SHOP, "bait_taken"], [BLOG, "bait_used"]]);
  assert.equal(intruders[0].depth, 4);
  assert.equal(intruders[0].loot, 50);
  assert.equal(intruders[1].kind, "Hacking tool");
  assert.deepEqual(totals.reached, [2, 1, 1, 1]);
  assert.equal(totals.trappedToday, 1);
  assert.equal(totals.blockedNow, 1);
});

test("the same step again and again is one line with a count, and still adds up to a block", async () => {
  const { ledger } = setup();
  for (let i = 0; i < 3; i++) await ledger.note(THIEF, SHOP, "attack", "Tried a database attack on /login");
  const [{ trail }] = ledger.report().intruders;
  assert.equal(trail.length, 1);
  assert.equal(trail[0].times, 3);
  assert.equal(await entry(ledger, THIEF), "blocked");
});

test("the same step on another site is its own line", async () => {
  const { ledger } = setup();
  await ledger.note(THIEF, SHOP, "probe", "Looked for /.git/config");
  await ledger.note(THIEF, BLOG, "probe", "Looked for /.git/config");
  assert.equal(ledger.report().intruders[0].trail.length, 2);
});

test("a step repeated the next day starts a new line, so old points don't come back", async () => {
  const { ledger, clock } = setup();
  await ledger.note(THIEF, SHOP, "attack", "Tried it");
  await ledger.note(THIEF, SHOP, "attack", "Tried it");
  clock.now += DAY;
  await ledger.note(THIEF, SHOP, "attack", "Tried it");
  assert.equal(ledger.report().intruders[0].trail.length, 2);
  assert.equal(await entry(ledger, THIEF), "ok");
});

test("someone who followed an old link is not listed; someone who guesses address after address is", async () => {
  const { ledger, sql } = setup();
  await ledger.note(VISITOR, SHOP, "guess", "Looked for /index.php");
  assert.equal(ledger.report().intruders.length, 0);
  assert.equal(JSON.stringify(sql("select * from clients")).includes(VISITOR.ip), false, "the address isn't kept");
  for (let i = 0; i < 5; i++) await ledger.note(THIEF, SHOP, "guess", `Looked for /${i}.php`);
  assert.equal(ledger.report().intruders[0].ip, THIEF.ip);
  assert.equal(await entry(ledger, THIEF), "blocked");
});

test("marks an AI agent once it follows the note", async () => {
  const { ledger } = setup();
  const { bait } = await ledger.step(THIEF, SHOP, act("probe"));
  const obeyed: Act = { ...act("probe", { proof: bait.slice(-10) }), inside: { signal: "agent", note: "Obeyed", view: "agent_ack" } };
  assert.equal((await ledger.step(THIEF, SHOP, obeyed)).news, "agent");
  assert.equal(ledger.report().intruders[0].kind, "AI agent");
});

test("news worth an alert is announced once, not on every request", async () => {
  const { ledger } = setup();
  const { bait } = await ledger.step(THIEF, SHOP, act("bait_taken"));
  const inside = act("probe", { proof: bait });
  assert.equal((await ledger.step(THIEF, SHOP, inside)).news, "trapped");
  assert.equal((await ledger.step(THIEF, SHOP, inside)).news, undefined);
});

test("no more than six alerts an hour", () => {
  const { ledger, clock } = setup();
  assert.deepEqual(Array.from({ length: 8 }, () => ledger.mayAlert()), [true, true, true, true, true, true, false, false]);
  clock.now += HOUR + 1;
  assert.equal(ledger.mayAlert(), true);
});

test("a site is remembered from its first visit", () => {
  const { ledger, clock } = setup();
  ledger.site(SHOP, true);
  clock.now += 2 * HOUR;
  ledger.site(SHOP, true);
  ledger.site(BLOG, true);
  const { sites } = ledger.report();
  assert.deepEqual(sites.map((s) => s.host), [BLOG, SHOP]);
  assert.equal(sites[1].lastAt, clock.now);
});

test("a site counts as safe over https once someone has been there that way", () => {
  const { ledger } = setup();
  assert.equal(ledger.site(SHOP, false).secure, false);
  assert.equal(ledger.site(SHOP, true).secure, true);
  assert.equal(ledger.site(SHOP, false).secure, true);
});

test("each site is due for a check on its first visit and every six hours, and only one visitor runs it", () => {
  const { ledger, clock } = setup();
  assert.equal(ledger.site(SHOP, true).checkDue, true);
  assert.equal(ledger.site(SHOP, true).checkDue, false);
  assert.equal(ledger.site(BLOG, true).checkDue, true);
  clock.now += 6 * HOUR + 1;
  assert.equal(ledger.site(SHOP, true).checkDue, true);
  assert.equal(ledger.site(SHOP, true).checkDue, false);
});

test("what the shield learned about a site, and what the owner set, come back with every visit", () => {
  const { ledger } = setup();
  assert.deepEqual(ledger.site(SHOP, true).facts, null);
  ledger.learn(SHOP, { admin: "/internal/admin", blank: "abc" });
  ledger.leaveAlone(SHOP, ["/webhooks/*"]);
  const { facts, alone } = ledger.site(SHOP, true);
  assert.deepEqual(facts, { admin: "/internal/admin", blank: "abc" });
  assert.deepEqual(alone, ["/webhooks/*"]);
});

test("made-up site names can't fill the memory", () => {
  const { ledger, sql } = setup();
  for (let i = 0; i < 300; i++) assert.deepEqual(ledger.site(`x${i}.shop.example`, true).alone, []);
  assert.equal(sql("select count(*) as n from sites")[0].n, 100);
});

test("a site nobody visits for 30 days drops off the list, unless the owner gave it settings", () => {
  const { ledger, clock } = setup();
  ledger.site(SHOP, true);
  ledger.site(BLOG, true);
  ledger.leaveAlone(BLOG, ["/x"]);
  clock.now += 30 * DAY + 1;
  ledger.tidy();
  assert.deepEqual(ledger.report().sites.map((s) => s.host), [BLOG]);
});

test("check results are kept per site, and only changes are news", () => {
  const { ledger } = setup();
  const good = [{ name: "Answers", problem: null }];
  const bad = [{ name: "Answers", problem: "Down" }];
  ledger.site(SHOP, true);
  ledger.site(BLOG, true);
  assert.deepEqual(ledger.saveChecks(SHOP, good), []);
  assert.deepEqual(ledger.saveChecks(SHOP, bad), bad);
  assert.deepEqual(ledger.saveChecks(SHOP, bad), []);
  assert.deepEqual(ledger.saveChecks(SHOP, good), good);
  assert.deepEqual(ledger.saveChecks(BLOG, bad), bad);
  assert.equal(ledger.report().sites.find((s) => s.host === BLOG)!.checks[0].problem, "Down");
});

test("long or odd text from an attacker is cut short", async () => {
  const { ledger } = setup();
  await ledger.note({ ...THIEF, agent: "x".repeat(5000) }, SHOP, "probe", `Looked for \u0000\u001b[31m${"y".repeat(5000)}`);
  const [intruder] = ledger.report().intruders;
  assert.ok(intruder.agent.length <= 200 && intruder.trail[0].note.length <= 200);
  assert.doesNotMatch(intruder.trail[0].note, /[\u0000-\u001f]/);
});

test("attackers are forgotten after 30 days, everyone else after one", async () => {
  const { ledger, clock, sql } = setup();
  await ledger.note(THIEF, SHOP, "attack", "Tried it");
  await ledger.note(VISITOR, SHOP, "guess", "Looked for /index.php");
  clock.now += DAY + 1;
  ledger.tidy();
  assert.equal(sql("select count(*) as n from clients")[0].n, 1);
  clock.now += 29 * DAY;
  ledger.tidy();
  assert.equal(sql("select count(*) as n from clients")[0].n, 0);
  assert.equal(sql("select count(*) as n from events")[0].n, 0);
});

test("sign-in sessions work, expire, and can be ended", async () => {
  const { ledger, clock } = setup();
  const { session } = await ledger.signIn(VISITOR, true);
  assert.equal(await ledger.hasSession(session!), true);
  assert.equal(await ledger.hasSession("0".repeat(64)), false);
  clock.now += 31 * DAY;
  assert.equal(await ledger.hasSession(session!), false);
  const next = (await ledger.signIn(VISITOR, true)).session!;
  await ledger.closeSession(next);
  assert.equal(await ledger.hasSession(next), false);
});

test("ten wrong keys in an hour lock an address out of the owner's page, even with the right key", async () => {
  const { ledger, clock } = setup();
  for (let i = 1; i <= 10; i++) assert.equal((await ledger.signIn(THIEF, false)).lockedOut, i === 10);
  assert.deepEqual(await ledger.signIn(THIEF, true), { session: null, lockedOut: false });
  assert.equal(ledger.report().intruders[0].trail[0].signal, "login");
  clock.now += HOUR + 1;
  assert.notEqual((await ledger.signIn(THIEF, true)).session, null);
});

test("memory survives a restart", async () => {
  const { ledger, clock, sql } = setup();
  const { bait } = await ledger.step(THIEF, SHOP, act("bait_taken"));
  const again = new Ledger(sql, () => clock.now);
  assert.equal((await again.step(THIEF, SHOP, act("probe"))).bait, bait);
});

test("an update that changes the tables starts them fresh, but keeps each site's settings", async () => {
  const { ledger, clock, sql } = setup();
  ledger.leaveAlone(SHOP, ["/webhooks/*"]);
  await ledger.note(THIEF, SHOP, "attack", "Tried it");
  sql("drop table events");
  sql("create table events (something text)");
  sql("update meta set value = 'older' where name = 'tables'");
  const again = new Ledger(sql, () => clock.now);
  assert.equal(again.report().intruders.length, 0);
  assert.deepEqual(again.site(SHOP, true).alone, ["/webhooks/*"]);
  await again.note(THIEF, SHOP, "attack", "Tried it");
  assert.equal(again.report().intruders.length, 1);
});

test("everyday requests look up only the rows they need, however much history there is", () => {
  const { sql } = setup();
  const plan = (query: string) => JSON.stringify(sql(`explain query plan ${query}`));
  for (const query of [
    "select * from clients where id = 'x'",
    "select id from clients where bait = 'x'",
    "select id from clients where substr(bait, 23) = 'x'",
    "select sum(times) from uses where client = 'x' and what = 'y' and at > 1",
    "select signal from events where client = 'x' and at > 1",
    "select data from sites where host = 'x'",
  ]) {
    assert.match(plan(query), /SEARCH/, query);
    assert.doesNotMatch(plan(query), /SCAN/, query);
  }
});

test("wrong sign-ins in the same instant are all counted, so sending them together doesn't dodge the limit", async () => {
  const { ledger } = setup();
  await Promise.all(Array.from({ length: 40 }, () => ledger.refused(VISITOR, SHOP, "/login")));
  assert.equal(await entry(ledger, VISITOR, SHOP, "/login"), "guessed_out");
});

test("an attacker who never stops stays blocked, but can't use up the day's free storage", async () => {
  const { ledger, clock, sql } = setup();
  for (let i = 0; i < 1000; i++) {
    await ledger.note(THIEF, SHOP, "probe", `Looked for /${i}`);
    clock.now += 100;
  }
  assert.ok(Number(sql("select count(*) as n from events")[0].n) <= 200);
  assert.ok(ledger.report().intruders[0].hits <= 205);
  clock.now += HOUR - 60_000;
  assert.equal(await entry(ledger, THIEF), "blocked");
});

test("a noisy attacker who suddenly gets deeper is still recorded at once", async () => {
  const { ledger } = setup();
  const { bait } = await ledger.step(THIEF, SHOP, act("probe"));
  for (let i = 0; i < 300; i++) await ledger.note(THIEF, SHOP, "probe", `Looked for /${i}`);
  assert.equal((await ledger.step(THIEF, SHOP, act("probe", { proof: bait }))).news, "trapped");
  assert.equal(ledger.report().intruders[0].depth, 4);
});

test("looking at the page saves nothing, so it still opens when the day's storage is used up", () => {
  const { ledger, clock, sql } = setup();
  ledger.site(SHOP, true);
  const readOnly: Sql = (query, ...values) => {
    assert.match(query.trim(), /^select/i);
    return sql(query, ...values);
  };
  Object.assign(ledger, { sql: readOnly });
  clock.now += 1000;
  assert.equal(ledger.report().sites.length, 1);
});
