import assert from "node:assert/strict";
import { test } from "node:test";
import { isAbsent, learn, protect, robots } from "../src/site.ts";

const ORIGIN = "https://shop.example";
type Site = (url: URL, request: Request) => Response | Promise<Response>;
const asker = (site: Site) => async (request: Request) => site(new URL(request.url), request);
const page = (text: string, status = 200, headers: Record<string, string> = {}) =>
  new Response(text, { status, headers: { "content-type": "text/html", ...headers } });

const PLAIN: Site = (url) => (url.pathname === "/" ? page("home") : page("Nothing here", 404));
const APP: Site = (url) => page(`<title>App</title><script nonce="${crypto.randomUUID()}"></script><a href="${url.pathname}">${Date.now()}</a>`);

/** Would the shield treat this address as unused on this site? */
async function absent(site: Site, path: string, method = "GET") {
  const facts = (await learn(ORIGIN, asker(site)))!;
  const request = new Request(ORIGIN + path, { method, redirect: "manual" });
  return isAbsent(await asker(site)(request), request, facts.blank, asker(site));
}

test("a site that says 'not found' has nothing at that address", async () => {
  assert.deepEqual(await learn(ORIGIN, asker(PLAIN)), { admin: "/admin", blank: null });
  assert.equal(await absent(PLAIN, "/admin"), true);
  assert.equal(await absent(PLAIN, "/"), false);
});

test("a real admin page is noticed, so the fake one moves out of the way", async () => {
  for (const answer of [page("Sign in"), page("Who are you?", 401), page("No entry", 403), page("", 302, { location: "/login" })]) {
    const site: Site = (url) => (url.pathname === "/admin" ? answer.clone() : page("Nothing here", 404));
    assert.equal((await learn(ORIGIN, asker(site)))!.admin, "/internal/admin");
    assert.equal(await absent(site, "/admin"), false);
  }
});

test("a real admin page that lives at /admin/ is noticed too", async () => {
  const site: Site = (url) => {
    if (url.pathname === "/admin") return page("", 301, { location: `${ORIGIN}/admin/` });
    return url.pathname === "/admin/" ? page("Sign in") : page("Nothing here", 404);
  };
  assert.equal((await learn(ORIGIN, asker(site)))!.admin, "/internal/admin");
});

test("a site that adds a slash to every address, then says 'not found', has nothing there", async () => {
  const site: Site = (url) => {
    if (url.pathname === "/") return page("home");
    return url.pathname.endsWith("/") ? page("Nothing here", 404) : page("", 308, { location: `${url.pathname}/` });
  };
  assert.deepEqual(await learn(ORIGIN, asker(site)), { admin: "/admin", blank: null });
  assert.equal(await absent(site, "/admin"), true);
  assert.equal(await absent(site, "/api/internal/customers"), true);
});

test("an app that shows the same page for every address has nothing at made-up ones", async () => {
  const facts = (await learn(ORIGIN, asker(APP)))!;
  assert.notEqual(facts.blank, null);
  assert.equal(facts.admin, "/internal/admin", "its /admin may be real, and there's no way to tell");
  assert.equal(await absent(APP, "/internal/admin"), true);
  assert.equal(await absent(APP, "/api/internal/customers"), true);
});

test("a real page inside such an app is still found", async () => {
  const site: Site = (url, request) => (url.pathname === "/api/internal/users" ? Response.json([]) : APP(url, request));
  assert.equal(await absent(site, "/api/internal/users"), false);
});

test("a site that sends every unknown address to one place has nothing there", async () => {
  for (const place of ["/", "/login?next="]) {
    const site: Site = (url) =>
      page("", 302, { location: place.endsWith("=") ? place + encodeURIComponent(url.pathname) : place });
    assert.equal(await absent(site, "/internal/admin"), true, place);
  }
});

test("storage sites that say 'no entry' for missing files count as having nothing there", async () => {
  const site: Site = () =>
    new Response(`<Error><Code>AccessDenied</Code><RequestId>${crypto.randomUUID().slice(0, 18)}</RequestId></Error>`, {
      status: 403,
      headers: { "content-type": "application/xml" },
    });
  assert.equal(await absent(site, "/api/internal/customers"), true);
});

test("sending something to a page that only takes visits means nobody is there", async () => {
  const site: Site = (url, request) => (request.method === "GET" ? PLAIN(url, request) : page("Not allowed", 405));
  assert.equal(await absent(site, "/api/internal/customers", "POST"), true);
});

test("a site that is down teaches the shield nothing", async () => {
  assert.equal(await learn(ORIGIN, asker(() => page("Bad gateway", 502))), null);
  assert.equal(await absent((url, r) => (url.pathname === "/x" ? page("Oops", 500) : PLAIN(url, r)), "/x"), false);
});

test("the site's answer can still be shown after it was looked at", async () => {
  const request = new Request(`${ORIGIN}/internal/admin`);
  const answer = page("Real page");
  assert.equal(await isAbsent(answer, request, "something else", asker(PLAIN)), false);
  assert.equal(await answer.text(), "Real page");
});

test("pages get the safety headers they lack, and keep the ones they have", async () => {
  const bare = protect(page("home"), true);
  assert.equal(bare.headers.get("strict-transport-security"), "max-age=31536000");
  assert.equal(bare.headers.get("x-content-type-options"), "nosniff");
  assert.equal(await bare.text(), "home");
  const own = protect(page("home", 200, { "strict-transport-security": "max-age=5" }), true);
  assert.equal(own.headers.get("strict-transport-security"), "max-age=5");
});

test("a page keeps its status and all of its cookies", () => {
  const site = page("Nothing here", 404);
  site.headers.append("set-cookie", "a=1");
  site.headers.append("set-cookie", "b=2");
  const safe = protect(site, true);
  assert.equal(safe.status, 404);
  assert.deepEqual(safe.headers.getSetCookie(), ["a=1", "b=2"]);
});

test("a visitor on http isn't told to stay on https", () => {
  assert.equal(protect(page("home"), false).headers.has("strict-transport-security"), false);
});

test("anything that isn't a page is passed on untouched", () => {
  const image = new Response("...", { headers: { "content-type": "image/png" } });
  assert.equal(protect(image, true), image);
});

test("robots.txt keeps honest robots away from the decoys, and keeps the site's own rules", async () => {
  const own = new Response("User-agent: *\nDisallow: /cart", { headers: { "content-type": "text/plain" } });
  const text = await (await robots(own, "/admin")).text();
  assert.match(text, /^User-agent: \*\nDisallow: \/cart\n\n/);
  assert.match(text, /\nUser-agent: \*\nDisallow: \/admin\nDisallow: \/api\/internal\/\n$/);
});

test("a site without a robots.txt gets one", async () => {
  for (const answer of [page("Nothing here", 404), page("<!doctype html>the app's page")]) {
    const made = await robots(answer, "/internal/admin");
    assert.equal(made.status, 200);
    assert.match(made.headers.get("content-type")!, /^text\/plain/);
    assert.match(await made.text(), /^User-agent: \*\nDisallow: \/internal\/admin\n/);
  }
});

test("a robots.txt that can't be read right now is left as it is", async () => {
  for (const status of [304, 500, 503]) {
    const answer = new Response(status === 304 ? null : "Oops", { status });
    assert.equal(await robots(answer, "/admin"), answer);
  }
});
