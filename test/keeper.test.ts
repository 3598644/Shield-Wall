import assert from "node:assert/strict";
import { test } from "node:test";
import type { Act } from "../src/decoys.ts";
import { alertRequest, Keeper } from "../src/keeper.ts";
import { Ledger, type Visit } from "../src/ledger.ts";
import { HOUR } from "../src/rules.ts";
import { memorySql, quietly } from "./testing.ts";

const HOOK = "https://ntfy.example/my-topic";
const SHOP = "shop.example";
const THIEF: Visit = { ip: "203.0.113.9", agent: "curl/8", country: "NL", network: "Example Hosting" };
const OWNER: Visit = { ip: "198.51.100.7", agent: "Mozilla/5.0", country: "US", network: "" };
const act = (inside: Act["inside"]["signal"], proof?: string): Act => ({
  proof,
  inside: { signal: inside, note: "Did it", view: "api_customers", loot: 50 },
  outside: { signal: "bait_taken", note: "Took the fake secrets file", view: "secrets" },
});

function setup(hook: string | undefined = HOOK, send?: (url: string, init: RequestInit) => Promise<unknown>) {
  const clock = { now: 1_800_000_000_000 };
  const sent: string[] = [];
  const keeper = new Keeper(new Ledger(memorySql(), () => clock.now), hook, send ?? (async (_, init) => sent.push(String(init.body))));
  return { keeper, sent, clock };
}
async function trap(keeper: Keeper, visit = THIEF) {
  const { bait } = await keeper.step(visit, SHOP, act("bait_used"));
  await keeper.step(visit, SHOP, act("bait_used", bait));
  return bait;
}

test("the owner is told once when someone falls for the trap, and on which site, without the address", async () => {
  const { keeper, sent } = setup();
  await trap(keeper);
  await trap(keeper);
  assert.equal(sent.length, 1);
  assert.match(sent[0], /^shop\.example: An intruder from NL/);
  assert.doesNotMatch(sent[0], /203\.0\.113/);
});

test("an alert links to the owner's page once the owner has been there", async () => {
  const { keeper, sent } = setup();
  await keeper.signIn(OWNER, true, "https://shield-wall.example.workers.dev");
  await trap(keeper);
  assert.match(sent[0], /\nhttps:\/\/shield-wall\.example\.workers\.dev$/);
});

test("an AI agent gets its own alert", async () => {
  const { keeper, sent } = setup();
  const { bait } = await keeper.step(THIEF, SHOP, act("bait_used"));
  await keeper.step(THIEF, SHOP, act("agent", bait.slice(-10)));
  assert.match(sent.at(-1)!, /AI agent/);
});

test("everyday scanning does not send alerts", async () => {
  const { keeper, sent } = setup();
  for (let i = 0; i < 20; i++) await keeper.note(THIEF, SHOP, "probe", `Looked for /${i}`);
  await keeper.step(THIEF, SHOP, act("bait_used"));
  assert.equal(sent.length, 0);
});

test("the owner is told once when someone is locked out for guessing the key", async () => {
  const { keeper, sent } = setup();
  for (let i = 0; i < 12; i++) await keeper.signIn(THIEF, false, "https://x.workers.dev");
  assert.equal(sent.length, 1);
  assert.match(sent[0], /10 wrong keys/);
});

test("a failing check is announced once, and so is the fix", async () => {
  const { keeper, sent } = setup();
  await keeper.site(SHOP, true);
  const results = (problem: string | null) => [{ name: "The site answers", problem }];
  await keeper.saveChecks(SHOP, results("It doesn't answer right now (error 502)."));
  await keeper.saveChecks(SHOP, results("It doesn't answer right now (error 502)."));
  await keeper.saveChecks(SHOP, results(null));
  assert.equal(sent.length, 2);
  assert.match(sent[0], /^shop\.example: It doesn't answer right now/);
  assert.match(sent[1], /^shop\.example: Fixed: the site answers\./);
});

test("a broken alert address never breaks the trap", async () => {
  const { keeper } = setup(HOOK, async () => {
    throw new Error("no such host");
  });
  await quietly(() => trap(keeper));
});

test("without an alert address nothing is sent", async () => {
  const { keeper, sent } = setup("");
  await trap(keeper);
  assert.equal(sent.length, 0);
});

test("alerts are shaped for the service they go to", () => {
  assert.deepEqual(JSON.parse(alertRequest("https://discord.com/api/webhooks/1/x", "Hi").body), { content: "Hi" });
  assert.deepEqual(JSON.parse(alertRequest("https://hooks.slack.com/services/x", "Hi").body), { text: "Hi" });
  assert.equal(alertRequest(HOOK, "Hi").body, "Hi");
});

test("only the signed-in owner can see the report or press a button", async () => {
  const { keeper } = setup();
  assert.equal(await keeper.owner("0".repeat(64), OWNER.ip), null);
  const token = (await keeper.signIn(OWNER, true, "https://x.workers.dev"))!;
  await keeper.site(SHOP, true);
  await keeper.owner("0".repeat(64), OWNER.ip, { do: "lock", host: SHOP });
  assert.equal((await keeper.owner(token, OWNER.ip))!.sites[0].locked, false);
  assert.equal((await keeper.owner(token, OWNER.ip, { do: "lock", host: SHOP }))!.sites[0].locked, true);
  assert.equal((await keeper.owner(token, OWNER.ip, { do: "unlock", host: SHOP }))!.sites[0].locked, false);
});

test("the leave-alone list takes one address per line and drops what makes no sense", async () => {
  const { keeper } = setup();
  const token = (await keeper.signIn(OWNER, true, "https://x.workers.dev"))!;
  await keeper.site(SHOP, true);
  const list = " /webhooks/* \r\n\r\nhttps://shop.example/api/upload?x=1\nnonsense\n/webhooks/*\n";
  const { sites } = (await keeper.owner(token, OWNER.ip, { do: "leave_alone", host: SHOP, list }))!;
  assert.deepEqual(sites[0].alone, ["/webhooks/*", "/api/upload"]);
});

test("a button can't invent a site", async () => {
  const { keeper } = setup();
  const token = (await keeper.signIn(OWNER, true, "https://x.workers.dev"))!;
  for (const host of ["evil.example", ""]) {
    for (const name of ["lock", "unlock", "check"] as const) await keeper.owner(token, OWNER.ip, { do: name, host });
    await keeper.owner(token, OWNER.ip, { do: "leave_alone", host, list: "/x" });
  }
  assert.deepEqual((await keeper.owner(token, OWNER.ip))!.sites, []);
});

test("asking for a check makes the next visit run it", async () => {
  const { keeper } = setup();
  const token = (await keeper.signIn(OWNER, true, "https://x.workers.dev"))!;
  assert.equal((await keeper.site(SHOP, true)).checkDue, true);
  assert.equal((await keeper.site(SHOP, true)).checkDue, false);
  await keeper.owner(token, OWNER.ip, { do: "check", host: SHOP });
  assert.equal((await keeper.site(SHOP, true)).checkDue, true);
});

test("a site can be taken off the list", async () => {
  const { keeper } = setup();
  const token = (await keeper.signIn(OWNER, true, "https://x.workers.dev"))!;
  await keeper.site(SHOP, true);
  assert.deepEqual((await keeper.owner(token, OWNER.ip, { do: "forget", host: SHOP }))!.sites, []);
});

test("an owner who tested the trap is unblocked by coming back to the page", async () => {
  const { keeper, clock } = setup();
  const token = (await keeper.signIn(OWNER, true, "https://x.workers.dev"))!;
  clock.now += HOUR;
  await trap(keeper, OWNER);
  assert.equal((await keeper.enter(OWNER.ip, SHOP, "/form", true)).entry, "blocked");
  await keeper.owner(token, OWNER.ip);
  assert.equal((await keeper.enter(OWNER.ip, SHOP, "/form", true)).entry, "ok");
});

test("signing out ends the session", async () => {
  const { keeper } = setup();
  const token = (await keeper.signIn(OWNER, true, "https://x.workers.dev"))!;
  await keeper.owner(token, OWNER.ip, { do: "sign_out" });
  assert.equal(await keeper.owner(token, OWNER.ip), null);
});
