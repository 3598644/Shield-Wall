import assert from "node:assert/strict";
import { test } from "node:test";
import { page, quietly, SMALL, wall, type Site } from "./testing.ts";

const HOME = "https://shield-wall.example.workers.dev/";
const KEY = "correct horse battery staple";
const THIEF = "203.0.113.9";

/** The shield with a key set, one visited site, and helpers that act like the owner's browser. */
async function setup(site: Site = SMALL) {
  const it = wall({ site, env: { SHIELD_KEY: KEY } });
  let cookie = "";
  const press = async (fields: Record<string, string>, headers: Record<string, string> = {}) => {
    const response = await it.post(HOME, fields, { headers: { origin: new URL(HOME).origin, cookie, ...headers } });
    cookie = response.headers.get("set-cookie")?.split(";")[0] ?? cookie;
    return response;
  };
  const open = async () => (await it.visit(HOME, { headers: { cookie } })).text();
  await it.settle();
  return { ...it, press, open, signIn: () => press({ do: "sign_in", key: KEY }) };
}

test("the page stays shut until the owner sets a key, and says how", async () => {
  for (const SHIELD_KEY of [undefined, "too short"]) {
    const { visit } = wall({ env: { SHIELD_KEY } });
    const text = await (await visit(HOME)).text();
    assert.match(text, /SHIELD_KEY/);
    assert.doesNotMatch(text, /<input/);
  }
});

test("without signing in, the page shows a form and nothing else", async () => {
  const { visit, open } = await setup();
  await visit("/.env", { from: THIEF });
  const text = await open();
  assert.match(text, /type="password"/);
  assert.doesNotMatch(text, /shop\.example|203\.0\.113/);
});

test("the right key opens the page; a wrong one does not", async () => {
  const { press, open, signIn } = await setup();
  const wrong = await press({ do: "sign_in", key: "guess" });
  assert.equal(wrong.status, 401);
  assert.match(await wrong.text(), /didn&#39;t work|didn't work/);
  const right = await signIn();
  assert.equal(right.status, 303);
  assert.equal(right.headers.get("location"), "/");
  assert.match(await open(), /shop\.example/);
});

test("the page comes ready-made from the memory, because a visit on the free plan may not compute long enough", async () => {
  const { visit } = wall({ env: { SHIELD_KEY: KEY }, store: { page: async () => "<p>ready-made</p>" } });
  const response = await visit(HOME, { headers: { cookie: `__Host-shield=${"a".repeat(64)}` } });
  assert.equal(await response.text(), "<p>ready-made</p>");
});

test("the sign-in cookie can't be read by scripts or used from other sites' forms, but survives a tap on an alert", async () => {
  const { signIn } = await setup();
  assert.match((await signIn()).headers.get("set-cookie")!, /^__Host-shield=[0-9a-f]{64}; Path=\/; Max-Age=\d+; HttpOnly; Secure; SameSite=Lax$/);
});

test("ten wrong keys lock that address out for an hour, even with the right key", async () => {
  const { press, signIn, clock } = await setup();
  for (let i = 0; i < 10; i++) await press({ do: "sign_in", key: "guess" });
  assert.equal((await signIn()).status, 401);
  clock.now += 3_600_001;
  assert.equal((await signIn()).status, 303);
});

test("only the front page exists there, and none of the decoys", async () => {
  const { visit } = await setup();
  for (const path of ["/admin", "/.env", "/robots.txt", "/x"]) {
    const response = await visit(new URL(path, HOME).href);
    assert.equal(response.status, 404, path);
    assert.doesNotMatch(await response.text(), /ADMIN|Staff/);
  }
});

test("each site can be locked, unlocked and taken off the list", async () => {
  const { press, open, signIn, post } = await setup();
  await signIn();
  await press({ do: "lock", host: "shop.example" });
  assert.match(await open(), /is locked/);
  assert.equal((await post("/contact")).status, 503);
  await press({ do: "unlock", host: "shop.example" });
  assert.equal((await post("/contact")).status, 200);
  await press({ do: "forget", host: "shop.example" });
  assert.doesNotMatch(await open(), /id="site-shop\.example"/);
});

test("the leave-alone list can be edited", async () => {
  const { press, open, signIn } = await setup();
  await signIn();
  await press({ do: "leave_alone", host: "shop.example", list: "/hooks/*\n/feed" });
  assert.match(await open(), /<textarea[^>]*>\/hooks\/\*\n\/feed<\/textarea>/);
});

test("an intruder can be unblocked", async () => {
  const { press, open, signIn, visit, post } = await setup();
  for (let i = 0; i < 3; i++) await visit("/?id=1'+or+1=1", { from: THIEF });
  await signIn();
  const id = (await open()).match(/name="id" value="([0-9a-f]{64})"/)![1];
  await press({ do: "unblock", id });
  assert.equal((await post("/contact", undefined, { from: THIEF })).status, 200);
});

test("pressing 'Check now' visits the site, which runs the check", async () => {
  const { press, signIn, reached } = await setup();
  await signIn();
  await press({ do: "check", host: "shop.example" });
  assert.ok(reached.includes("GET /robots.txt"), "the visit goes out");
  await press({ do: "check", host: "evil.example" });
  assert.equal(reached.filter((r) => r.includes("robots")).length, 1, "only to sites on the list");
});

test("buttons do nothing without a session, or when pressed from another site", async () => {
  const { press, signIn, post } = await setup();
  await press({ do: "lock", host: "shop.example" });
  assert.equal((await post("/contact")).status, 200);
  await signIn();
  assert.equal((await press({ do: "lock", host: "shop.example" }, { origin: "https://evil.example" })).status, 403);
  assert.equal((await post("/contact")).status, 200);
});

test("signing out ends the session everywhere", async () => {
  const { press, open, signIn, visit } = await setup();
  const cookie = (await signIn()).headers.get("set-cookie")!.split(";")[0];
  await press({ do: "sign_out" });
  assert.match(await open(), /type="password"/);
  assert.match(await (await visit(HOME, { headers: { cookie } })).text(), /type="password"/);
});

test("text sent by an attacker can't run or break the page", async () => {
  const { open, signIn, visit } = await setup();
  const agent = `"><script>alert(1)</script>`;
  await visit("/wp-login.php/<img src=x onerror=alert(1)>", { from: THIEF, headers: { "user-agent": agent } });
  await visit("/.git/<b>x", { from: THIEF, headers: { "user-agent": agent } });
  await signIn();
  const text = await open();
  assert.match(text, /&lt;script&gt;/);
  assert.doesNotMatch(text, /<script|<img|<b>x/);
});

test("the page runs no scripts, loads nothing from elsewhere, can't be framed and isn't kept", async () => {
  const { visit } = await setup();
  const { headers } = await visit(HOME);
  assert.match(headers.get("content-security-policy")!, /^default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'/);
  assert.equal(headers.get("cache-control"), "no-store");
  assert.equal(headers.get("x-robots-tag"), "noindex");
});

test("a new shield explains how to add the first site", async () => {
  const { visit, post } = wall({ env: { SHIELD_KEY: KEY } });
  const headers = { origin: new URL(HOME).origin };
  const cookie = (await post(HOME, { do: "sign_in", key: KEY }, { headers })).headers.get("set-cookie")!.split(";")[0];
  const text = await (await visit(HOME, { headers: { cookie } })).text();
  assert.match(text, /first shield/i);
  assert.match(text, /example\.com\/\*/);
  assert.match(text, /Fail open/);
});

test("the headline says what needs the owner, in plain words", async () => {
  const leaky: Site = (url, r) => (url.pathname === "/.env" ? new Response("REAL_PASSWORD=x") : SMALL(url, r));
  const trouble = await setup(leaky);
  await trouble.signIn();
  assert.match(await trouble.open(), /1 thing needs fixing/);

  const calm = await setup();
  await calm.signIn();
  assert.match(await calm.open(), /All quiet/);
  const env = await (await calm.visit("/.env", { from: THIEF })).text();
  await calm.visit("/api/internal/customers?limit=100", { from: THIEF, headers: { "x-api-key": env.match(/ik_prod_\w+/)![0] } });
  const text = await calm.open();
  assert.match(text, /1 intruder fell for the trap/);
  assert.match(text, /100 fake customers/);
});

test("trouble in one site doesn't hide the page for the others", async () => {
  const it = await setup(() => page("Bad gateway", 502));
  await it.signIn();
  assert.match(await it.open(), /doesn&#39;t answer|doesn't answer/);
});

test("if the shield's memory is down, the page says so", async () => {
  const down = () => Promise.reject(new Error("down"));
  const { visit } = wall({ env: { SHIELD_KEY: KEY }, store: { page: down } });
  const response = await quietly(() => visit(HOME, { headers: { cookie: `__Host-shield=${"0".repeat(64)}` } }));
  assert.equal(response.status, 503);
  assert.match(await response.text(), /Your sites are still up/);
});
