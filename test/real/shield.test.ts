import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { drill } from "../../src/drill.ts";
import { shop } from "./site.ts";
import { HOME, KEY, startWorld } from "./world.ts";

const thief = { from: "203.0.113.9", cf: { country: "NL", asOrganization: "Example Hosting" } };
const form = { "content-type": "application/x-www-form-urlencoded" };
/** Every request that reached the real site. */
const reached: string[] = [];
let world: Awaited<ReturnType<typeof startWorld>>;
let cookie = "";

before(async () => {
  world = await startWorld((request, answer) => {
    reached.push(`${request.headers.host} ${request.method} ${request.url}`);
    if (request.headers.host === "leaky.example") {
      const secret = ["sk", "live", "x".repeat(30)].join("_");
      const isScript = request.url === "/app.js";
      return void answer.setHeader("content-type", isScript ? "text/javascript" : "text/html").end(isScript ? `pay("${secret}")` : '<script src="/app.js"></script>');
    }
    void shop(request, answer);
  });
  await world.visit("/");
  await until(() => reached.includes("shop.example GET /.git/config"));
  reached.length = 0;
});
after(() => world?.close());

async function until(isTrue: () => boolean | Promise<boolean>): Promise<void> {
  for (let i = 0; i < 100; i++) {
    if (await isTrue()) return;
    await new Promise((done) => setTimeout(done, 100));
  }
  throw new Error(`It never happened: ${isTrue}\n${world.log()}`);
}
const press = (fields: Record<string, string>) =>
  world.visit("/", { host: HOME, method: "POST", headers: { ...form, origin: `https://${HOME}`, cookie }, body: String(new URLSearchParams(fields)) });
const ownersPage = async () => (await world.visit("/", { host: HOME, headers: { cookie } })).text;

test("an attack is refused and never reaches the site", async () => {
  assert.equal((await world.visit("/item?id=1%27%20or%201=1", thief)).status, 403);
  assert.equal((await world.visit("/echo", { method: "POST", headers: form, body: "name=%27+or+1%3D1--", ...thief })).status, 403);
  assert.deepEqual(reached, []);
});

test("the intruder finds a way in and gets away with made-up customers", async () => {
  const secrets = await world.visit("/.env", thief);
  const key = secrets.text.match(/ik_prod_\w+/)![0];
  const list = await world.visit("/api/internal/customers?limit=100", { ...thief, headers: { "x-api-key": key } });
  const { customers } = JSON.parse(list.text) as { customers: { email: string }[] };
  assert.equal(customers.length, 100);
  assert.ok(customers.every(({ email }) => email.endsWith("@example.com")));

  const password = secrets.text.match(/ADMIN_PASSWORD=(\S+)/)![1];
  const body = String(new URLSearchParams({ username: "admin", password }));
  const signedIn = await world.visit("/admin", { method: "POST", headers: form, body, ...thief });
  assert.equal(signedIn.status, 303);
  const sid = signedIn.headers["set-cookie"]![0].split(";")[0];
  const csv = await world.visit("/admin/customers.csv", { headers: { cookie: sid }, ...thief });
  assert.equal(csv.text.trim().split("\n").length, 501);
});

test("by now they're blocked, and everyone else isn't", async () => {
  assert.equal((await world.visit("/echo", { method: "POST", headers: form, body: "a=1", ...thief })).status, 403);
  assert.equal((await world.visit("/echo", { method: "POST", headers: form, body: "a=1" })).status, 200);
});

test("the owner signs in and sees all of it", async () => {
  assert.doesNotMatch(await ownersPage(), /203\.0\.113/);
  assert.equal((await press({ do: "sign_in", key: "wrong" })).status, 401);
  const right = await press({ do: "sign_in", key: KEY });
  assert.equal(right.status, 303);
  cookie = right.headers["set-cookie"]![0].split(";")[0];
  const page = await ownersPage();
  for (const text of ["203.0.113.9", "from the Netherlands", "Example Hosting", "Tried a database attack on /item", "Took the fake secrets file", "600 fake customers", "Blocked for"]) {
    assert.ok(page.includes(text), text);
  }
});

test("a secret key in a site's public code is found on the first visit", async () => {
  await world.visit("/", { host: "leaky.example" });
  await until(async () => (await ownersPage()).includes("leaky.example:</strong> A secret Stripe key"));
});

test("a lock works at once, and only for that site", async () => {
  await press({ do: "lock", host: "shop.example" });
  const send = (host: string) => world.visit("/echo", { host, method: "POST", headers: form, body: "a=1" });
  assert.equal((await send("shop.example")).status, 503);
  assert.equal((await send("other.example")).status, 200);
});

test("nothing is forgotten when Cloudflare restarts it", async () => {
  await world.restart();
  assert.match(await ownersPage(), /203\.0\.113\.9/);
  assert.equal((await world.visit("/echo", { method: "POST", headers: form, body: "a=1" })).status, 503, "still locked");
  await press({ do: "unlock", host: "shop.example" });
  assert.equal((await world.visit("/echo", { method: "POST", headers: form, body: "a=1", ...thief })).status, 403, "still blocked");
});

test("visitors on http are sent to https", async () => {
  const moved = await world.visit("/moved?a=1", { secure: false });
  assert.deepEqual([moved.status, moved.headers.location], [301, "https://shop.example/moved?a=1"]);
});

test("the drill holds, from start to finish", async () => {
  const send = async (url: string, { method, headers, body }: RequestInit = {}) => {
    const { pathname, search } = new URL(url);
    const ask = { method, headers: headers as Record<string, string>, body: body as string | undefined, from: "203.0.113.77" };
    const { status, headers: answered, text } = await world.visit(pathname + search, ask);
    const cookies = answered["set-cookie"] ?? [];
    return new Response(status === 204 ? null : text, { status, headers: cookies.map((cookie): [string, string] => ["set-cookie", cookie]) });
  };
  const steps = await drill(send, "https://shop.example");
  assert.deepEqual(steps.filter((step) => !step.ok), []);
});

test("nothing went wrong along the way", () => {
  assert.doesNotMatch(world.log(), /error|failed|uncaught|exception/i);
});
