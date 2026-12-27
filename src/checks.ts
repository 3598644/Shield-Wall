// The regular look at each site, the way an attacker would start: is it up, does
// it hand out private files, and is there a secret key in the code it sends to everyone?

import { readStart } from "./inspect.ts";
import type { CheckResult } from "./ledger.ts";
import type { Ask } from "./site.ts";

/** Reads some code and names the first secret key in it. */
export type FindKey = (code: ReadableStream) => Promise<string | null>;

const MOST_SCRIPTS = 10;
const LONGEST_PAGE = 1_000_000;
const SETTINGS_FILE = /^\s*(?:export\s+)?[A-Z][A-Z0-9_]*\s*=/m;
const DATABASE_COPY = /\b(?:create table|insert into)\b|^-- (?:mysql|mariadb|postgresql)/im;

/** Private files, and what they look like inside. Many sites answer every address, so only the content proves anything. */
const PRIVATE_FILES: [string, RegExp][] = [
  ["/.env", SETTINGS_FILE],
  ["/.env.local", SETTINGS_FILE],
  ["/.env.production", SETTINGS_FILE],
  ["/.git/config", /^\s*\[core\]/m],
  ["/.git/HEAD", /^ref: refs\//],
  ["/.aws/credentials", /aws_access_key_id/i],
  ["/id_rsa", /PRIVATE KEY/],
  ["/backup.sql", DATABASE_COPY],
  ["/dump.sql", DATABASE_COPY],
  ["/database.sql", DATABASE_COPY],
  ["/backup.zip", /^PK/],
];

export async function checkSite(origin: string, ask: Ask, findKey: FindKey, retryAfter = 5000): Promise<CheckResult[]> {
  const get = (path: string, redirect: RequestRedirect = "manual") => ask(new Request(new URL(path, origin), { redirect }));

  // It has to fail twice in a row, so one dropped connection isn't a false alarm.
  let home = await get("/", "follow");
  if (home.status >= 500) {
    await new Promise((done) => setTimeout(done, retryAfter));
    home = await get("/", "follow");
  }
  if (home.status >= 500) return [{ name: "The site answers", problem: `It doesn't answer right now (error ${home.status}).` }];

  const { text: html } = await readStart(home, LONGEST_PAGE);
  const [files, keys] = await Promise.all([openFiles(get), leakedKey(html, new URL(home.url || origin), new URL(origin), get, findKey)]);
  return [
    { name: "The site answers", problem: null },
    { name: "No private files are open", problem: files },
    { name: "No secret keys in its public code", problem: keys },
  ];
}

async function openFiles(get: (path: string) => Promise<Response>): Promise<string | null> {
  const found = await Promise.all(
    PRIVATE_FILES.map(async ([path, content]) => {
      const { text } = await readStart(await get(path), 4096);
      return content.test(text) && !/<(?:!doctype|html|head|body)\b/i.test(text) ? path : null;
    }),
  );
  const open = found.filter((path) => path !== null);
  if (open.length === 0) return null;
  const them = open.length === 1 ? "it" : "them";
  return `Your site has ${open.join(" and ")} where anyone could open ${them}. The shield hides ${them} for now. Take ${them} off the site, then replace every password and key inside.`;
}

async function leakedKey(
  html: string,
  page: URL,
  site: URL,
  get: (path: string) => Promise<Response>,
  findKey: FindKey,
): Promise<string | null> {
  const scripts = [...html.matchAll(/\b(?:src|href)\s*=\s*["']?([^"'\s>]+\.m?js\b[^"'\s>]*)/gi)]
    .flatMap(([, link]) => (URL.canParse(link, page) ? [new URL(link, page)] : []))
    .filter((url) => url.host === site.host)
    .map((url) => url.pathname + url.search);
  const inPage = await findKey(new Response(html).body!);
  if (inPage) return advice(inPage, "your home page");
  const found = await Promise.all(
    [...new Set(scripts)].slice(0, MOST_SCRIPTS).map(async (path) => {
      const { ok, body } = await get(path);
      const key = ok && body ? await findKey(body) : null;
      return key && advice(key, path);
    }),
  );
  return found.find((problem) => problem !== null) ?? null;
}

const advice = (key: string, where: string) =>
  `A secret ${key} key is in ${where}, where anyone can read it. Replace the key, then keep the new one on your server.`;

const KEYS: [string, RegExp][] = [
  ["Stripe", /\b[sr]k_live_[0-9a-zA-Z]{20,}/],
  ["Supabase", /\bsb_secret_[\w-]{20,}/],
  ["Anthropic", /\bsk-ant-[\w-]{20,}/],
  ["OpenAI", /\bsk-(?:proj|svcacct|admin)-[\w-]{20,}|\bsk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20}/],
  ["Amazon", /\bAKIA[0-9A-Z]{16}\b/],
  ["GitHub", /\b(?:gh[pousr]_[a-zA-Z0-9]{36}|github_pat_\w{40,})/],
  ["Slack", /\bxox[abprs]-[\w-]{20,}/],
  ["SendGrid", /\bSG\.[\w-]{20,24}\.[\w-]{40,46}/],
  ["database", /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^\s:"'`@/]+:[^\s:"'`@/]{6,}@(?!localhost|127\.|host\b)[\w-]+\.[\w.-]+/],
  ["private", /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\\nr]*[A-Za-z0-9+/]{40}/],
];

/** Names the first secret key in some code, or null. Keys that are meant to be public don't count. */
export function keyIn(code: string): string | null {
  for (const [, payload] of code.matchAll(/\beyJ[\w-]{10,}\.(eyJ[\w-]{10,})\.[\w-]{10,}/g)) {
    try {
      const { role } = JSON.parse(atob(payload.replace(/-/g, "+").replace(/_/g, "/"))) as { role?: unknown };
      if (role === "service_role") return "Supabase";
    } catch {
      // Not a key after all.
    }
  }
  return KEYS.find(([, pattern]) => pattern.test(code))?.[0] ?? null;
}
