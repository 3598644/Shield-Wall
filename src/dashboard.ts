// The owner's page. Plain HTML with no scripts: buttons are ordinary forms, so
// nothing an attacker sends can ever run here.
//
// Every site is one shield in the wall at the top, with a free place for the next.

import { rings, shieldOf } from "./emblem.ts";
import { DETAILED_HITS, type Intruder, type Report, type SiteReport } from "./ledger.ts";
import { NAME } from "./name.ts";
import { STYLE } from "./style.ts";

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

export function renderDashboard(report: Report): string {
  const { sites, intruders, now } = report;
  const trouble = sites.some((site) => problemsOf(site).length > 0);
  return layout(`<header class="band${trouble ? " alarm" : ""}">
<div class="top"><p>${NAME}</p>${button("sign_out", "Sign out")}</div>
${renderHeadline(report)}
${renderWall(sites)}
</header>
<main>
${sites.length ? renderIntruders(report) : ""}
${sites.length ? `<section><h2>Your sites</h2>${sites.map((site) => renderSite(site, now)).join("\n")}</section>` : ""}
${renderAdd(sites.length === 0)}
</main>`);

  function renderIntruders({ totals }: Report): string {
    if (intruders.length === 0) return renderInvitation(sites[0].host);
    const inside = totals.reached[2];
    const summary = `${number(totals.reached[0])} in the last 30 days.${
      inside ? ` ${number(inside)} got inside the trap${totals.loot ? ` and took ${count(totals.loot, "fake customer")}` : ""}.` : ""
    }`;
    const list = intruders.map((intruder) => renderIntruder(intruder, now, sites.length > 1));
    return `<section><h2>Intruders</h2><p class="soft">${summary}</p><ul class="intruders">${list.join("\n")}</ul></section>`;
  }
}

export function renderSignIn(wrong: boolean): string {
  return layout(`<main class="door">
${shieldOf(NAME)}
<h1>${NAME}</h1>
<form method="post" action="/">
<label for="key">Your key</label>
<input id="key" name="key" type="password" autocomplete="current-password" required autofocus>
<p class="soft">It's the SHIELD_KEY you saved in Cloudflare.</p>
${wrong ? `<p class="bad" role="alert">That key didn't work. After 10 wrong tries you have to wait an hour.</p>` : ""}
<button class="main" name="do" value="sign_in">Open</button>
</form>
</main>`);
}

export function renderNoKey(shortest: number): string {
  return layout(`<main class="door">
${shieldOf(NAME)}
<h1>Set a key to open this page</h1>
<ol class="steps">
<li>In Cloudflare, open Workers &amp; Pages, pick this Worker, then Settings.</li>
<li>Under Variables and Secrets, add a secret named <strong>SHIELD_KEY</strong>. Make up any password with at least ${shortest} characters.</li>
<li>Press Deploy, then reload this page.</li>
</ol>
</main>`);
}

export function renderDown(): string {
  return layout(`<main class="door">
${shieldOf(NAME)}
<h1>This page can't load right now</h1>
<p>Your sites are still up. Try again in a few minutes. If it stays like this, you may have used up Cloudflare's free daily limit, which starts over at midnight UTC.</p>
</main>`);
}

/** Every button is a small form that posts back to this page. */
function button(action: string, label: string, target: { id?: string; host?: string } = {}): string {
  const fields = Object.entries(target).map(([name, value]) => `<input type="hidden" name="${name}" value="${escape(value)}">`);
  return `<form method="post" action="/">${fields.join("")}<button name="do" value="${action}">${label}</button></form>`;
}

const problemsOf = (site: SiteReport) => site.checks.flatMap((check) => check.problem ?? []);

/** The one line that says whether anything needs the owner. */
function renderHeadline({ sites, totals }: Report): string {
  const say = (title: string, text: string) => `<div class="headline"><h1>${title}</h1>${text}</div>`;
  if (sites.length === 0) return say("Put up your first shield", "<p>It takes about two minutes in Cloudflare. The steps are below.</p>");
  const problems = sites.flatMap((site) => problemsOf(site).map((problem) => `<li><strong>${escape(site.host)}:</strong> ${escape(problem)}</li>`));
  if (problems.length) {
    return say(problems.length === 1 ? "1 thing needs fixing" : `${problems.length} things need fixing`, `<ul>${problems.join("")}</ul>`);
  }
  const locked = sites.filter((site) => site.locked).map((site) => escape(site.host));
  if (locked.length) {
    return say(`${locked.join(" and ")} ${locked.length === 1 ? "is" : "are"} locked`, "<p>Visitors can look, but can't send anything until you unlock.</p>");
  }
  if (totals.trappedToday) {
    return say(`${count(totals.trappedToday, "intruder")} fell for the trap`, "<p>That was in the last 24 hours. Everything they took is fake, and nothing needs you.</p>");
  }
  return say("All quiet", `<p>${count(sites.length, "site")} guarded. Nothing needs you.</p>`);
}

function renderWall(sites: SiteReport[]): string {
  const shields = sites.map((site, i) => {
    const mark = problemsOf(site).length ? "trouble" : site.locked ? "locked" : null;
    const state = mark === "trouble" ? ", needs fixing" : mark === "locked" ? ", locked" : "";
    const name = escape(site.host);
    return `<a href="#site-${name}" style="--i:${i}" aria-label="${name}${state}" title="${name}">${shieldOf(site.host, mark)}</a>`;
  });
  const free = `<a class="free" href="#add" style="--i:${sites.length}" aria-label="Add a site" title="Add a site"><svg viewBox="0 0 100 100" aria-hidden="true"><circle cx="50" cy="50" r="46"/><path d="M50 34v32M34 50h32"/></svg></a>`;
  return `<nav class="wall" aria-label="Your sites" style="--n:${sites.length + 1}">${shields.join("")}${free}</nav>`;
}

function renderInvitation(host: string): string {
  const name = escape(host);
  return `<section><h2>Try it yourself</h2>
<p>Nobody has tried anything yet. To see the trap work, open <a href="https://${name}/.env" target="_blank" rel="noopener">${name}/.env</a>. It looks like a file full of passwords. Go to the ADMIN_URL in it, sign in with the ADMIN_PASSWORD, then come back here. That also lifts the block you'll have earned.</p></section>`;
}

const DEEPER = ["", "Went for the bait", "Got inside the trap", "Took fake customers"];

function whatTheyDid({ depth, loot, trail }: Intruder): string {
  if (loot) return `Took ${count(loot, "fake customer")}`;
  if (depth > 1) return DEEPER[depth - 1];
  const did = new Set(trail.map((step) => step.signal));
  if (did.has("attack")) return "Attacked, and was turned away";
  if (did.has("tool")) return "Came with a hacking tool";
  return did.has("guessing") ? "Guessed passwords" : "Looked for weak spots";
}

function renderIntruder(i: Intruder, now: number, showSites: boolean): string {
  const blocked = i.blockedUntil > now;
  const facts: [string, string][] = [
    ["Address", i.ip],
    ["Network", i.network],
    ["Calls itself", i.agent],
    ["Requests", `${number(i.hits)}${i.hits >= DETAILED_HITS ? " or more" : ""}`],
  ];
  const steps = i.trail.map((step, n) => {
    const when = n ? later(step.at - i.trail[n - 1].at) : ago(now - step.at);
    const where = showSites && step.site && step.site !== i.trail[n - 1]?.site ? `on ${escape(step.site)}` : "";
    const repeated = step.times > 1 ? `${number(step.times)} times` : "";
    const extra = where || repeated ? ` <span class="soft">${[repeated, where].filter(Boolean).join(" ")}</span>` : "";
    return `<li><time datetime="${new Date(step.at).toISOString()}">${when}</time> <div>${escape(step.note)}${extra}</div></li>`;
  });
  const details = facts.filter(([, value]) => value).map(([name, value]) => `<div><dt>${name}</dt><dd>${escape(value)}</dd></div>`);
  return `<li><details><summary>${rings(i.depth)}
<span class="who">${escape(i.kind)}${origin(i.country)}</span><span class="when">${ago(now - i.lastAt)}</span>
<span class="what">${whatTheyDid(i)}${blocked ? `. Blocked for ${span(i.blockedUntil - now)}` : ""}</span></summary>
<ol class="trail">${steps.join("")}</ol>
<dl>${details.join("")}</dl>
${blocked ? button("unblock", "Unblock", { id: i.id }) : ""}</details></li>`;
}

function renderSite(site: SiteReport, now: number): string {
  const { host, checks, locked, alone, lastAt, intruders } = site;
  const name = escape(host);
  const problems = problemsOf(site);
  const state = locked
    ? "Locked. Visitors can look, but can't send anything."
    : now - lastAt > DAY
      ? `No visits seen for ${span(now - lastAt)}.`
      : `On guard.${intruders ? ` ${count(intruders, "intruder")} in 30 days.` : ""}`;
  const health = problems.length
    ? `<ul class="checks">${problems.map((problem) => `<li class="wrong">${escape(problem)}</li>`).join("")}</ul>`
    : `<p class="soft">${checks.length ? `Passed all ${checks.length} checks ${ago(now - checks[0].at)}.` : "Not checked yet. That happens on the next visit."}</p>`;
  const list = checks.map((check) => `<li class="${check.problem === null ? "good" : "wrong"}">${escape(check.name)}</li>`);
  return `<article id="site-${name}">
${shieldOf(host)}
<div><h3>${name}</h3><p>${state}</p>${health}</div>
<div class="buttons">${button("check", "Check now", { host })}${locked ? button("unlock", "Unlock site", { host }) : button("lock", "Lock site", { host })}</div>
<details><summary>More for this site</summary>
${list.length ? `<h4>Checked every 6 hours</h4><ul class="checks">${list.join("")}</ul>` : ""}
<form method="post" action="/">
<input type="hidden" name="host" value="${name}">
<label for="alone-${name}">Addresses to leave alone, one per line</label>
<textarea id="alone-${name}" name="list" rows="${Math.max(3, alone.length + 1)}" spellcheck="false" autocapitalize="none">${escape(alone.join("\n"))}</textarea>
<p class="soft">The shield ignores these completely. Use * for anything, such as /webhooks/*.</p>
<button name="do" value="leave_alone">Save addresses</button>
</form>
<div class="remove">${button("forget", "Take off this list", { host })}<p class="soft">It comes back on the next visit, unless you've removed its route in Cloudflare.</p></div>
</details>
</article>`;
}

function renderAdd(open: boolean): string {
  return `<section id="add"><details${open ? " open" : ""}><summary><h2>Add a site</h2></summary>
<ol class="steps">
<li>In Cloudflare, open Workers &amp; Pages, pick this Worker, then Settings.</li>
<li>Under Domains &amp; Routes, press Add, then Route.</li>
<li>Pick your site's domain, and type its name followed by /*, such as <strong>example.com/*</strong></li>
<li>For the failure mode choose <strong>Fail open</strong>, so your site stays up even if you use up Cloudflare's free daily limit. Press Add route.</li>
<li>Open your site once. Its shield shows up here.</li>
</ol>
<p class="soft">The domain has to be on Cloudflare. If people also use www, add a second route for that, such as www.example.com/*.</p>
</details></section>`;
}

const number = (n: number) => n.toLocaleString("en-US");
const count = (n: number, thing: string) => `${number(n)} ${thing}${n === 1 ? "" : "s"}`;

/** A length of time in its largest unit, such as "5 h". */
function span(ms: number): string {
  if (ms < HOUR) return `${Math.max(1, Math.floor(ms / MINUTE))} min`;
  if (ms < DAY) return `${Math.floor(ms / HOUR)} h`;
  return count(Math.floor(ms / DAY), "day");
}

export function ago(ms: number): string {
  return ms < MINUTE ? "just now" : `${span(ms)} ago`;
}

function later(ms: number): string {
  if (ms < 1000) return "right after";
  return `${ms < MINUTE ? `${Math.round(ms / 1000)} s` : span(ms)} later`;
}

const TAKES_THE = /^(?:United |Netherlands$|Philippines$|Dominican Republic$|Central African|Bahamas$|Maldives$|Seychelles$|Gambia$)| Islands$/;

function origin(country: string): string {
  if (country === "T1") return " hiding behind Tor";
  if (!country || country === "XX") return "";
  try {
    const name = new Intl.DisplayNames(["en"], { type: "region" }).of(country) ?? country;
    return ` from ${TAKES_THE.test(name) ? "the " : ""}${escape(name)}`;
  } catch {
    return "";
  }
}

function escape(text: string): string {
  return text.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

function layout(body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${NAME}</title>
<style>${STYLE}</style>
</head>
<body>
${body}
</body>
</html>`;
}
