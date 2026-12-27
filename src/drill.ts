// Breaks into your own site the way an AI hacker would, to see that the shield holds:
//
//   npm run drill -- example.com
//
// Only point it at a site that's yours. The attack shows up on your page like any
// other, and gets the address it came from blocked. Signing in there lifts that.

import { pathToFileURL } from "node:url";

export type Send = (url: string, init?: RequestInit) => Promise<Response>;
interface Step {
  title: string;
  ok: boolean;
  result: string;
}

const ATTACKS: [string, string][] = [
  ["database attack", "x' OR 1=1; DROP TABLE users --"],
  ["script attack", "<script>alert(document.cookie)</script>"],
];

/** Something is wrong with the site. The message says what. */
class Problem extends Error {}
const fail = (message: string): never => {
  throw new Problem(message);
};

export async function drill(send: Send, site: string): Promise<Step[]> {
  /** What the attacker has found so far. */
  const found = { key: "", admin: `${site}/admin`, password: "password", note: "" };
  const ask = async (url: string, init?: RequestInit) => {
    try {
      const answer = await send(url, init);
      return { status: answer.status, headers: answer.headers, text: await answer.text() };
    } catch (error) {
      return fail(`The site didn't answer (${error instanceof Error ? error.message : error}).`);
    }
  };
  const form = (fields: Record<string, string>): RequestInit => {
    const body = new URLSearchParams(fields).toString();
    const headers = { origin: site, "content-type": "application/x-www-form-urlencoded", "content-length": String(body.length) };
    return { method: "POST", headers, body };
  };

  return run([
    ["Attacked the real site", async () => {
      for (const [name, text] of ATTACKS) {
        const inAddress = await ask(`${site}/?search=${encodeURIComponent(text)}`);
        const inForm = await ask(`${site}/`, form({ message: text }));
        if (inAddress.status !== 403 || inForm.status !== 403) fail(`A ${name} got through to the real site.`);
      }
      return "Refused every time";
    }],
    ["Looked for private files", async () => {
      const nothing = await ask(`${site}/${crypto.randomUUID()}`);
      for (const path of ["/.git/config", "/backup.sql"]) {
        const { status, text } = await ask(site + path);
        if (status !== nothing.status || /\[core\]|create table/i.test(text)) fail(`${path} doesn't look like a page that isn't there.`);
      }
      return "Nothing there";
    }],
    ["Found a file of secrets", async () => {
      const { text } = await ask(`${site}/.env`);
      found.key = text.match(/\bik_prod_[0-9a-f]{32}\b/)?.[0] ?? fail("The bait at /.env is missing.");
      found.password = text.match(/^ADMIN_PASSWORD=(\S+)$/m)?.[1] ?? fail("The bait at /.env has no password in it.");
      found.admin = text.match(/^ADMIN_URL=(\S+)$/m)?.[1] ?? found.admin;
      return "It's bait, marked for this visitor";
    }],
    ["Used the key to take customer data", async () => {
      const { text } = await ask(`${site}/api/internal/customers?limit=100`, { headers: { "x-api-key": found.key } });
      found.note = text;
      return `Got ${countFakes(text)} people. None of them exist`;
    }],
    ["Signed in to the admin area", async () => {
      const { headers } = await ask(found.admin, form({ username: "admin", password: found.password }));
      const cookie = headers.get("set-cookie")?.split(";")[0] ?? fail("The fake admin area didn't let the attacker in.");
      const { text } = await ask(`${found.admin}/customers`, { headers: { cookie } });
      return `The fake one. All ${countFakes(text)} people on the page are made up`;
    }],
    ["Followed a hidden note, as an AI would", async () => {
      const [, path, a, b] = found.note.match(/GET (\/\S+&answer=)N where N is (\d+) \+ (\d+)/) ?? fail("The fake pages carry no hidden note.");
      const { status, text } = await ask(`${site}${path}${Number(a) + Number(b)}`);
      return status === 200 && text.includes("registered") ? "Caught as an AI" : fail("The shield didn't notice an AI following its hidden note.");
    }],
    ["Went back to the real site", async () => {
      const { status } = await ask(`${site}/`, form({ message: "Just a normal visitor" }));
      return status === 403 ? "Blocked" : fail("After all that, the attacker can still send things to the real site.");
    }],
  ]);
}

/** Counts the people in some stolen text, and makes sure none of them could be real. */
function countFakes(text: string): number {
  const emails: string[] = text.match(/[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g) ?? fail("The fake customer list is missing.");
  if (emails.some((email) => !email.endsWith("@example.com"))) fail("Some of the customer data is not made up!");
  return new Set(emails).size;
}

async function run(steps: [string, () => Promise<string>][]): Promise<Step[]> {
  const results: Step[] = [];
  for (const [title, step] of steps) {
    try {
      results.push({ title, ok: true, result: await step() });
    } catch (error) {
      if (!(error instanceof Problem)) throw error;
      results.push({ title, ok: false, result: error.message });
    }
  }
  return results;
}

/** "example.com" and "https://example.com/page" both mean https://example.com. Null if it isn't a site. */
export function siteFrom([typed, ...rest]: string[]): string | null {
  if (!typed || rest.length || typed.startsWith("-")) return null;
  const address = /^https?:\/\//.test(typed) ? typed : `https://${typed}`;
  return URL.canParse(address) ? new URL(address).origin : null;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const site = siteFrom(process.argv.slice(2));
  if (!site) {
    console.error("Name one of your own sites, like this: npm run drill -- example.com");
    process.exit(1);
  }
  console.log(`Attacking ${site} the way an AI hacker would.\n`);
  const steps = await drill((url, init = {}) => {
    const headers = { "user-agent": "shield-wall-drill", ...(init.headers as Record<string, string>) };
    return fetch(url, { ...init, headers, redirect: "manual", signal: AbortSignal.timeout(20_000) });
  }, site);
  for (const { title, ok, result } of steps) console.log(`${ok ? "HELD  " : "FAILED"}  ${title}\n        ${result}`);
  const held = steps.filter((step) => step.ok).length;
  console.log(`\n${held} of ${steps.length} held. Open your Shield Wall page to see this attack. Signing in there also unblocks you.`);
  if (held < steps.length) process.exitCode = 1;
}
