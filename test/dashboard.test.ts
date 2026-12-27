import assert from "node:assert/strict";
import { test } from "node:test";
import { ago, renderDashboard } from "../src/dashboard.ts";
import type { Intruder, Report, SiteReport } from "../src/ledger.ts";
import { HOUR } from "../src/rules.ts";

const NOW = 1_800_000_000_000;
const siteOf = (host: string, extra: Partial<SiteReport> = {}): SiteReport => ({
  host, firstAt: NOW - HOUR, lastAt: NOW - 60_000, locked: false, alone: [], intruders: 0,
  checks: [{ name: "The site answers", problem: null, at: NOW - HOUR }], ...extra,
});
const intruderOf = (extra: Partial<Intruder> = {}): Intruder => ({
  id: "a".repeat(64), ip: "203.0.113.9", country: "NL", network: "Example Hosting", agent: "curl/8", kind: "Script", firstAt: NOW - HOUR,
  lastAt: NOW - 60_000, hits: 3, depth: 1, loot: 0, blockedUntil: 0,
  trail: [{ at: NOW - 60_000, site: "a.example", signal: "probe", note: "Looked for /.git/config", times: 1 }], ...extra,
});
const show = (sites: SiteReport[], intruders: Intruder[] = [], totals: Partial<Report["totals"]> = {}) =>
  renderDashboard({ now: NOW, sites, intruders, totals: { reached: [intruders.length, 0, 0, 0], trappedToday: 0, blockedNow: 0, loot: 0, ...totals } });
const count = (text: string, piece: string) => text.split(piece).length - 1;

test("there is one shield in the wall for every site, and a free place for the next", () => {
  for (const names of [["a.example"], ["a.example", "b.example", "c.example"]]) {
    const wall = show(names.map((name) => siteOf(name))).match(/<nav class="wall"[\s\S]*?<\/nav>/)![0];
    assert.equal(count(wall, "<a "), names.length + 1);
    for (const name of names) assert.ok(wall.includes(`href="#site-${name}"`), name);
    assert.match(wall, /href="#add"/);
  }
});

test("a site's shield always looks the same, and different from its neighbours'", () => {
  const faces = (names: string[]) => [...show(names.map((name) => siteOf(name))).matchAll(/<svg class="shield"[\s\S]*?<\/svg>/g)].map(([svg]) => svg);
  const [first, second] = faces(["a.example", "b.example"]);
  assert.notEqual(first, second);
  assert.equal(faces(["c.example", "a.example"])[1], first);
});

test("problems on several sites are gathered at the top, each with its site", () => {
  const bad = (problem: string) => ({ checks: [{ name: "x", problem, at: NOW }] });
  const text = show([siteOf("a.example", bad("It broke.")), siteOf("b.example"), siteOf("c.example", bad("It leaks."))]);
  const top = text.slice(0, text.indexOf('class="wall"'));
  assert.match(top, /2 things need fixing/);
  assert.match(top, /a\.example[\s\S]*It broke\.[\s\S]*c\.example[\s\S]*It leaks\./);
});

test("a trail names the site when it changes, and only if you have more than one", () => {
  const at = (site: string, n: number) => ({ at: NOW - 60_000 + n, site, signal: "probe" as const, note: `Step ${n}`, times: 1 });
  const trail = [at("a.example", 1), at("a.example", 2), at("b.example", 3)];
  const steps = (names: string[]) => show(names.map((name) => siteOf(name)), [intruderOf({ trail })]).match(/<ol class="trail">[\s\S]*?<\/ol>/)![0];
  assert.doesNotMatch(steps(["a.example"]), /\.example/);
  const both = steps(["a.example", "b.example"]);
  assert.deepEqual([count(both, "on a.example"), count(both, "on b.example")], [1, 1]);
});

test("a healthy site takes one line, and a broken one says what's wrong", () => {
  const checks = (problem: string | null) => ["The site answers", "No private files are open"].map((name, i) => ({ name, problem: i ? problem : null, at: NOW - HOUR }));
  assert.match(show([siteOf("a.example", { checks: checks(null) })]), /Passed all 2 checks 1 h ago/);
  const broken = show([siteOf("a.example", { checks: checks("/.env is open.") })]);
  assert.doesNotMatch(broken, /Passed all/);
  assert.match(broken.slice(broken.indexOf("<article")), /\/\.env is open\./);
});

test("an intruder's line says who, how far and until when they're blocked", () => {
  const text = show([siteOf("a.example")], [intruderOf({ kind: "AI agent", depth: 4, loot: 125, blockedUntil: NOW + 2 * HOUR + 1 })]);
  assert.match(text, /AI agent from the Netherlands/);
  assert.match(text, /Took 125 fake customers/);
  assert.match(text, /Blocked for 2 h/);
});

test("everything clickable has a name, and nothing refers to a missing part of the page", () => {
  const text = show([siteOf("a.example", { locked: true }), siteOf("b.example")], [intruderOf({ blockedUntil: NOW + HOUR })]);
  for (const [, id] of text.matchAll(/href="#([^"]+)"/g)) assert.ok(text.includes(`id="${id}"`), id);
  for (const [, id] of text.matchAll(/<label for="([^"]+)"/g)) assert.ok(text.includes(`id="${id}"`), id);
  assert.doesNotMatch(text, /<button[^>]*>\s*<\/button>/);
  const ids = [...text.matchAll(/ id="([^"]+)"/g)].map(([, id]) => id);
  assert.equal(new Set(ids).size, ids.length, "no id is used twice");
});

test("times read the way people say them", () => {
  assert.equal(ago(5_000), "just now");
  assert.equal(ago(5 * 60_000), "5 min ago");
  assert.equal(ago(3 * HOUR), "3 h ago");
  assert.equal(ago(24 * HOUR), "1 day ago");
  assert.equal(ago(72 * HOUR), "3 days ago");
});
