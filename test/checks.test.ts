import assert from "node:assert/strict";
import { test } from "node:test";
import { checkSite, keyIn } from "../src/checks.ts";

const ORIGIN = "https://shop.example";
const page = (text: string, status = 200, type = "text/html") => new Response(text, { status, headers: { "content-type": type } });

/** Runs the regular check on a site made of a few files. Anything else on it is "not found". */
async function check(files: Record<string, string | (() => Response)>) {
  const asked: string[] = [];
  const ask = async (request: Request) => {
    const url = new URL(request.url);
    asked.push(url.host === "shop.example" ? url.pathname : url.href);
    const file = Object.hasOwn(files, url.pathname) ? files[url.pathname] : null;
    return file === null ? page("Nothing here", 404) : typeof file === "string" ? page(file) : file();
  };
  const read = async (code: ReadableStream) => keyIn(await new Response(code).text());
  const results = await checkSite(ORIGIN, ask, read, 0);
  return { asked, problems: Object.fromEntries(results.map((r) => [r.name, r.problem])) };
}
const ANSWERS = "The site answers";
const FILES = "No private files are open";
const KEYS = "No secret keys in its public code";

test("a healthy site passes everything", async () => {
  const { problems } = await check({ "/": "<h1>Hello</h1>" });
  assert.deepEqual(problems, { [ANSWERS]: null, [FILES]: null, [KEYS]: null });
});

test("a site that is down is reported, and nothing is claimed about the rest", async () => {
  const { problems } = await check({ "/": () => page("Bad gateway", 502) });
  assert.deepEqual(Object.keys(problems), [ANSWERS]);
  assert.match(problems[ANSWERS]!, /502/);
});

test("one hiccup is not an outage", async () => {
  let visits = 0;
  const { problems } = await check({ "/": () => (++visits === 1 ? page("Oops", 500) : page("Hello")) });
  assert.equal(problems[ANSWERS], null);
});

const LEFT_OPEN: Record<string, string> = {
  "/.env": "# mine\nDB_PASSWORD=hunter2",
  "/.env.production": "API_KEY = x",
  "/.git/config": "[core]\n\tbare = false",
  "/.git/HEAD": "ref: refs/heads/main",
  "/backup.sql": `-- PostgreSQL database dump\n${"x".repeat(9000)}`,
  "/dump.sql": "CREATE TABLE users (id int);",
  "/backup.zip": "PK\u0003\u0004rest",
  "/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----",
};
for (const [path, content] of Object.entries(LEFT_OPEN)) {
  test(`${path} left open is found`, async () => {
    const { problems } = await check({ "/": "Hello", [path]: content });
    assert.ok(problems[FILES]?.includes(path), String(problems[FILES]));
  });
}

test("an app that shows its own page for every address has no open files", async () => {
  const app = "<!doctype html><title>App</title><script>const A = 1;\nB=2</script>";
  const everywhere = new Proxy({}, { getOwnPropertyDescriptor: () => ({ value: app, configurable: true, enumerable: true }), get: () => app });
  assert.equal((await check(everywhere)).problems[FILES], null);
});

// Written in pieces, so nobody's key scanner mistakes this file for a leak.
const LEAKS: [string, string][] = [
  ["Stripe", `sk_${"live"}_${"a1B2".repeat(6)}`],
  ["Supabase", `sb_${"secret"}_${"a1B2".repeat(6)}`],
  ["OpenAI", `sk-${"proj"}-${"a1B2".repeat(8)}`],
  ["Anthropic", `sk-${"ant"}-api03-${"a1B2".repeat(8)}`],
  ["Amazon", `AK${"IA"}${"ABCD1234".repeat(2)}`],
  ["GitHub", `gh${"p"}_${"a1B2".repeat(9)}`],
  ["database", `postgres${"ql"}://admin:${"hunter22"}@db.shop.example:5432/x`],
  ["private", `-----BEGIN ${"PRIVATE"} KEY-----\\n${"MIIEvQIB".repeat(6)}`],
  ["Supabase", `eyJhbGciOiJIUzI1NiJ9.${btoa(JSON.stringify({ iss: "supabase", role: "service_role" })).replace(/=/g, "")}.c2lnbmF0dXJlLWhlcmU`],
];
test("secret keys are recognised", () => {
  for (const [name, key] of LEAKS) assert.match(String(keyIn(`const a="x";const k="${key}";b()`)), new RegExp(name), name);
});

test("keys that are meant to be public are fine", () => {
  const anon = `eyJhbGciOiJIUzI1NiJ9.${btoa(JSON.stringify({ iss: "supabase", role: "anon" })).replace(/=/g, "")}.c2lnbmF0dXJlLWhlcmU`;
  for (const text of [anon, `pk_${"live"}_${"a1B2".repeat(6)}`, `sb_${"publishable"}_${"a1B2".repeat(6)}`, "postgres://user:password@localhost/db", "sk_live_..."]) {
    assert.equal(keyIn(`const k="${text}"`), null, text);
  }
});

test("a key in one of the site's scripts is found, and named with the file", async () => {
  const { problems } = await check({
    "/": `<script src="/assets/app.js"></script>`,
    "/assets/app.js": `const stripe = "${LEAKS[0][1]}"`,
  });
  assert.match(problems[KEYS]!, /Stripe/);
  assert.match(problems[KEYS]!, /\/assets\/app\.js/);
  assert.doesNotMatch(problems[KEYS]!, /a1B2/, "the key itself is never repeated");
});

test("a key written into the page itself is found", async () => {
  const { problems } = await check({ "/": `<script>const k = "${LEAKS[1][1]}"</script>` });
  assert.match(problems[KEYS]!, /Supabase/);
});

test("only the site's own scripts are read, and not too many", async () => {
  const many = Array.from({ length: 40 }, (_, i) => `<script src="/s${i}.js"></script>`).join("");
  const { asked } = await check({ "/": `<script src="https://cdn.example/lib.js"></script><link rel="modulepreload" href="/m.mjs">${many}` });
  assert.equal(asked.some((address) => address.includes("cdn.example")), false);
  assert.ok(asked.includes("/m.mjs"));
  assert.ok(asked.length < 30, `${asked.length} requests`);
});
