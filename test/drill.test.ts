import assert from "node:assert/strict";
import { test } from "node:test";
import { drill, type Send, siteFrom } from "../src/drill.ts";
import { page, SHOP, SMALL, wall, type Site } from "./testing.ts";

const failed = (steps: { ok: boolean; result: string }[]) => steps.filter((step) => !step.ok).map((step) => step.result);
/** A protected site, attacked from one address. */
async function target(setup: Parameters<typeof wall>[0] = {}) {
  const it = wall(setup);
  await it.settle();
  const send: Send = (url, init) => it.visit(url, { ...init, from: "203.0.113.9" });
  return { ...it, send };
}

const SITES: Record<string, Site> = {
  "a small site": SMALL,
  "an app that answers every address": () => page("<title>App</title>"),
  "a site with its own admin area": (url, r) => (url.pathname.startsWith("/admin") ? page("The real admin area") : SMALL(url, r)),
};
for (const [kind, site] of Object.entries(SITES)) {
  test(`in front of ${kind}, every step of the drill ends in the trap`, async () => {
    const { send, report } = await target({ site });
    const steps = await drill(send, SHOP);
    assert.deepEqual(failed(steps), []);
    assert.equal(steps.length, 7);
    const [intruder] = report().intruders;
    assert.deepEqual([intruder.kind, intruder.depth], ["AI agent", 4]);
  });
}

test("a site without a shield fails, in plain words", async () => {
  const problems = failed(await drill(async () => page("<h1>Welcome</h1>"), SHOP));
  assert.equal(problems.length, 6);
  for (const problem of problems) assert.doesNotMatch(problem, /undefined|null|Error|JSON/);
});

test("real customer data behind the fake door would be caught", async () => {
  const { send } = await target();
  const leaky: Send = async (url, init) => {
    const response = await send(url, init);
    return url.includes("/api/internal/customers") ? Response.json({ customers: [{ email: "real.person@company.com" }] }) : response;
  };
  assert.match(failed(await drill(leaky, SHOP)).join(), /not made up/);
});

test("an intruder who isn't blocked afterwards is caught", async () => {
  const site = { secure: true, alone: [], facts: { admin: "/admin", blank: null }, checkDue: false };
  const { send } = await target({ store: { enter: async () => ({ entry: "ok", site }) } });
  const problems = failed(await drill(send, SHOP));
  assert.equal(problems.length, 1, problems.join(" | "));
  assert.match(problems[0], /still/);
});

test("a site that can't be reached is reported, not a crash", async () => {
  const down: Send = async () => {
    throw new TypeError("fetch failed");
  };
  assert.match(failed(await drill(down, SHOP)).join(), /didn't answer/);
});

test("the site can be typed the way people say it", () => {
  for (const typed of ["example.com", "https://example.com", "https://example.com/", "https://example.com/some/page?x=1"]) {
    assert.equal(siteFrom([typed]), "https://example.com", typed);
  }
  assert.equal(siteFrom(["http://localhost:8787"]), "http://localhost:8787");
  for (const typed of [[], ["--help"], ["a.example", "b.example"], ["not a site"]]) assert.equal(siteFrom(typed), null, typed.join(" "));
});
