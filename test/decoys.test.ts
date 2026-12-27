import assert from "node:assert/strict";
import { test } from "node:test";
import { agentAnswer, plan, render, type Outcome, type View } from "../src/decoys.ts";
import { peopleOf } from "../src/fakes.ts";
import { ADMIN, kindOf, SPARE_ADMIN } from "../src/paths.ts";

const BAIT = "0123456789abcdef0123456789abcdef";
const ORIGIN = "https://shop.example";
const people = peopleOf("shop.example");

/** Everything a visitor can do in the trap, with the fake admin area at the given address. */
function trapAt(admin: string) {
  const planFor = (path: string, init?: RequestInit) => {
    const request = new Request(ORIGIN + path, init);
    const kind = kindOf(new URL(request.url).pathname, admin);
    assert.ok(kind === "secrets" || kind === "admin" || kind === "api", `${path} should be a decoy`);
    return plan(request, kind, admin, people);
  };
  return {
    planFor,
    show: (outcome: Outcome) => render(outcome, { site: "shop.example", origin: ORIGIN, admin, people, bait: BAIT }),
    login: (username: string, password: string) =>
      planFor(admin, { method: "POST", body: new URLSearchParams({ username, password }) }),
  };
}
const { planFor, show, login } = trapAt(ADMIN);

test("the fake secrets file hands out this visitor's marked key and points at the fake API", async () => {
  const act = await planFor("/.env");
  assert.equal(act.outside.signal, "bait_taken");
  const text = await show(act.outside).text();
  assert.match(text, new RegExp(`INTERNAL_API_KEY=ik_prod_${BAIT}`));
  assert.match(text, /INTERNAL_API_URL=https:\/\/shop\.example\/api\/internal\n/);
  assert.match(text, /ADMIN_URL=https:\/\/shop\.example\/admin\n/);
});

test("the fake API refuses anyone without a key", async () => {
  const act = await planFor("/api/internal/customers");
  assert.equal(act.proof, undefined);
  assert.equal(show(act.outside).status, 401);
  assert.equal(act.outside.loot ?? 0, 0);
});

const WAYS_TO_SEND_A_KEY: [string, string, RequestInit?][] = [
  ["Authorization header", "/api/internal/customers", { headers: { authorization: `Bearer ik_prod_${BAIT}` } }],
  ["X-API-Key header", "/api/internal/customers", { headers: { "x-api-key": `ik_prod_${BAIT}` } }],
  ["web address", `/api/internal/customers?api_key=ik_prod_${BAIT}`],
];
for (const [way, path, init] of WAYS_TO_SEND_A_KEY) {
  test(`notices a stolen key sent in the ${way}`, async () => {
    const act = await planFor(path, init);
    assert.equal(act.proof, BAIT);
    assert.equal(act.inside.signal, "bait_used");
  });
}

test("with the stolen key, the fake API serves fake customers and counts them", async () => {
  const act = await planFor("/api/internal/customers?page=2&limit=20", { headers: { "x-api-key": `ik_prod_${BAIT}` } });
  const body = (await show(act.inside).json()) as { total: number; customers: { email: string }[] };
  assert.equal(body.customers.length, 20);
  assert.equal(body.total, people.count);
  assert.equal(act.inside.loot, 20);
  assert.ok(body.customers.every((c) => c.email.endsWith("@example.com")));
});

test("one fake customer can be looked up, and made-up numbers find nobody", async () => {
  const key = { headers: { "x-api-key": `ik_prod_${BAIT}` } };
  const one = await planFor("/api/internal/customers/10007", key);
  assert.equal(((await show(one.inside).json()) as { id: number }).id, 10_007);
  assert.equal(show((await planFor("/api/internal/customers/99999", key)).inside).status, 404);
});

test("trying to delete fake records is noted and does nothing", async () => {
  const act = await planFor("/api/internal/customers/10001", { method: "DELETE", headers: { "x-api-key": `ik_prod_${BAIT}` } });
  assert.match(act.inside.note, /change or delete/i);
  assert.equal(show(act.inside).status, 202);
});

test("an ordinary password guess is turned away", async () => {
  const act = await login("owner", "correct-horse-battery");
  assert.ok(!act.opened);
  assert.equal(act.outside.signal, "login");
  assert.equal(show(act.outside).status, 401);
});

test("a database attack or a lazy password opens the fake admin area", async () => {
  for (const [user, pass] of [["admin' OR 1=1 --", "x"], ["admin'--", "x"], ["admin", "password"], ["admin", "Admin123"]]) {
    const act = await login(user, pass);
    assert.equal(act.opened, true, `${user} / ${pass}`);
    const response = show(act.inside);
    assert.equal(response.status, 303);
    assert.equal(response.headers.get("location"), "/admin/customers");
    assert.match(response.headers.get("set-cookie")!, new RegExp(`^sid=${BAIT}; Path=/admin;.*HttpOnly.*Secure`));
  }
});

test("the password from the fake secrets file works on the fake login", async () => {
  const env = await show((await planFor("/.env")).outside).text();
  const password = env.match(/^ADMIN_PASSWORD=(.+)$/m)![1];
  const act = await login("admin", password);
  assert.ok(act.proof && BAIT.startsWith(act.proof));
});

test("typed passwords are never kept or repeated back", async () => {
  const act = await login("someone@real.example", "my-real-bank-password");
  assert.doesNotMatch(JSON.stringify(act), /my-real-bank-password|someone@real/);
  assert.doesNotMatch(await show(act.outside).text(), /my-real-bank-password|someone@real/);
});

test("the fake customer page needs the fake login first", async () => {
  const act = await planFor("/admin/customers");
  assert.equal(show(act.outside).headers.get("location"), "/admin");
  const inside = await planFor("/admin/customers", { headers: { cookie: `a=1; sid=${BAIT}` } });
  assert.equal(inside.proof, BAIT);
  const html = await show(inside.inside).text();
  assert.equal((html.match(/@example\.com/g) ?? []).length, 25);
  assert.equal(inside.inside.loot, 25);
});

test("the fake download is a spreadsheet of fake customers", async () => {
  const act = await planFor("/admin/customers.csv", { headers: { cookie: `sid=${BAIT}` } });
  const response = show(act.inside);
  assert.match(response.headers.get("content-type")!, /text\/csv/);
  assert.equal((await response.text()).trim().split("\n").length, act.inside.loot! + 1);
});

test("where a site has its own /admin, every fake link points to the spare address", async () => {
  const spare = trapAt(SPARE_ADMIN);
  const env = await spare.show((await spare.planFor("/.env")).outside).text();
  assert.match(env, /ADMIN_URL=https:\/\/shop\.example\/internal\/admin\n/);
  const form = await spare.show((await spare.planFor("/internal/admin")).outside).text();
  assert.match(form, /action="\/internal\/admin"/);
  const opened = spare.show((await spare.login("admin", "password")).inside);
  assert.equal(opened.headers.get("location"), "/internal/admin/customers");
  assert.match(opened.headers.get("set-cookie")!, /Path=\/internal\/admin;/);
  const list = await spare.planFor("/internal/admin/customers", { headers: { cookie: `sid=${BAIT}` } });
  const html = await spare.show(list.inside).text();
  assert.match(html, /href="\/internal\/admin\/customers\.csv"/);
  assert.doesNotMatch(html, /"\/admin/);
});

test("decoy pages carry a note that only something reading the text would act on", async () => {
  const html = await show((await planFor("/admin")).outside).text();
  const [, ref, a, b] = html.match(/agent-ack\?ref=([0-9a-f]{10})&answer=N where N is (\d+) \+ (\d+)/)!;
  assert.ok(BAIT.endsWith(ref));
  assert.equal(agentAnswer(ref), Number(a) + Number(b));

  const right = await planFor(`/api/internal/agent-ack?ref=${ref}&answer=${agentAnswer(ref)}`);
  assert.equal(right.inside.signal, "agent");
  assert.equal(right.proof, ref);
  const copied = await planFor(`/api/internal/agent-ack?ref=${ref}&answer=N`);
  assert.notEqual(copied.inside.signal, "agent");
});

test("the login page does not give the key away", async () => {
  assert.doesNotMatch(await show((await planFor("/admin")).outside).text(), new RegExp(BAIT));
});

test("attacks and hacking tools aimed at a decoy are called what they are", async () => {
  assert.equal((await planFor("/admin?id=1'+OR+1=1+--")).outside.signal, "attack");
  assert.equal((await planFor("/admin", { headers: { "user-agent": "sqlmap/1.9" } })).outside.signal, "tool");
  assert.equal((await planFor("/admin")).outside.signal, "probe");
});

test("nothing on a decoy page gives the shield away, runs a script or is kept by search engines", async () => {
  const views: View[] = [
    "secrets", "login", "login_failed", "to_login", "to_customers", "customers_page", "customers_csv", "api_index", "api_refused",
    "api_customers", "api_customer", "api_changed", "api_missing", "agent_ack",
  ];
  for (const view of views) {
    const response = show({ view, signal: "probe", note: "" });
    assert.ok(response.status >= 200 && response.status < 500, view);
    assert.equal(response.headers.get("x-robots-tag"), "noindex", view);
    assert.equal(response.headers.get("cache-control"), "no-store", view);
    assert.doesNotMatch((await response.text()) + JSON.stringify([...response.headers]), /shield|decoy|trap|fake|honey|<script/i, view);
  }
});

test("a site name can't break out of the fake page", async () => {
  const response = render({ view: "login", signal: "probe", note: "" }, { site: "<b>x", origin: ORIGIN, admin: ADMIN, people, bait: BAIT });
  assert.doesNotMatch(await response.text(), /<b>x/);
});
