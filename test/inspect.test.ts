import assert from "node:assert/strict";
import { test } from "node:test";
import { attackIn, attackInAddress, attackInBody, clientAddress, isHackingTool, readText, visitorKind } from "../src/inspect.ts";
import { ATTACKS, PAGES, WRITING } from "./texts.ts";

const from = (ip: string) => clientAddress(new Headers({ "cf-connecting-ip": ip }));
const address = (rest: string) => attackInAddress(new URL(`https://example.com${rest}`));
const send = (type: string, body: string) =>
  new Request("https://example.com/form", { method: "POST", headers: { "content-type": type }, body });

test("an IPv4 visitor is known by their address", () => {
  assert.equal(from("203.0.113.9"), "203.0.113.9");
  assert.equal(from("::ffff:203.0.113.9"), "203.0.113.9");
});

test("an IPv6 visitor is known by their network, so changing the last half doesn't help", () => {
  assert.equal(from("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), "2001:db8:1:2::/64");
  assert.equal(from("2001:DB8:0001:0002::1"), "2001:db8:1:2::/64");
  assert.equal(from("2001:db8::1"), "2001:db8:0:0::/64");
});

test("programs that run on Cloudflare share one address, so they're known by the site they belong to", () => {
  const worker = (site: string) => clientAddress(new Headers({ "cf-connecting-ip": "2a06:98c0:3600::103", "cf-worker": site }));
  assert.notEqual(worker("evil.example"), worker("payments.example"));
  assert.match(worker("evil.example"), /evil\.example/);
  assert.equal(from("2a06:98c0:3600::103"), "2a06:98c0:3600:0::/64");
});

test("a request with no address is still handled", () => {
  assert.equal(clientAddress(new Headers()), "unknown");
});

test("attacks are recognised and named", () => {
  for (const [name, texts] of Object.entries(ATTACKS)) {
    for (const text of texts) assert.equal(attackIn(text), name, text);
  }
});

test("hiding an attack behind encoding doesn't help", () => {
  assert.equal(attackIn("%27%20or%201%3D1"), "database attack");
  assert.equal(attackIn("%2527%2520or%25201%253D1"), "database attack");
  assert.equal(attackIn("%zz %27%20or%201%3D1"), "database attack", "one broken code must not switch the search off");
  assert.equal(attackIn("%2e%2e%2f%2e%2e%2fetc%2fpasswd"), "file attack");
});

test("ordinary writing is never mistaken for an attack", () => {
  for (const text of WRITING) assert.equal(attackIn(text), null, text);
});

test("a page editor can save visitor counters, videos and buttons", () => {
  for (const text of PAGES) assert.equal(attackIn(text), null, text);
});

test("the address is searched value by value", () => {
  assert.equal(address("/item?id=1'+or+1=1"), "database attack");
  assert.equal(address("/item?id=1%27%20or%201=1&x=2"), "database attack");
  assert.equal(address("/item?file=..%2f..%2fetc%2fpasswd"), "file attack");
  assert.equal(address("/item?x[__proto__][admin]=1"), "object attack");
  assert.equal(address("/static/..%2f..%2f..%2fetc/passwd"), "file attack");
  assert.equal(address("/search?q=rock+%26+roll&page=2"), null);
  assert.equal(address("/about-us/2024/06/?utm_source=mail&utm_campaign=it's-here"), null);
});

test("an address never needs script code, so any of it counts there", () => {
  assert.equal(address("/?q=<script src=//evil.example/x.js>"), "script attack");
  assert.equal(address("/?q=<a onmouseover=x>"), "script attack");
  assert.equal(address(`/?q=<a title=">" onmouseover=x>`), "script attack");
});

test("small forms and JSON are searched, and can still be read afterwards", async () => {
  const form = send("application/x-www-form-urlencoded", "user=admin'--&pass=x");
  assert.equal(await attackInBody(form), "database attack");
  assert.equal(await form.text(), "user=admin'--&pass=x");

  assert.equal(await attackInBody(send("application/json", `{"a":[{"b":"\\u0027 or 1=1"}]}`)), "database attack");
  assert.equal(await attackInBody(send("application/json", `{"__proto__":{"admin":true}}`)), "object attack");
  assert.equal(await attackInBody(send("application/graphql+json", `{"query":"{ a }"}`)), null);
  assert.equal(await attackInBody(send("application/json", `{"note":"dogs; cat and mouse"}`)), null);
});

test("a form with files in it is searched too, but not the files", async () => {
  const form = (fields: Record<string, string | Blob>) => {
    const body = new FormData();
    for (const [name, value] of Object.entries(fields)) body.append(name, value);
    return new Request("https://example.com/form", { method: "POST", body });
  };
  assert.equal(await attackInBody(form({ note: "' or 1=1" })), "database attack");
  assert.equal(await attackInBody(form({ note: "hello", photo: new Blob(["' or 1=1"]) })), null);
  const ordinary = form({ note: "hello" });
  assert.equal(await attackInBody(ordinary), null);
  assert.equal((await ordinary.formData()).get("note"), "hello");
});

test("data sent under another name is searched all the same", async () => {
  assert.equal(await attackInBody(send("text/plain", `{"id":"' or 1=1"}`)), "database attack");
  assert.equal(await attackInBody(send("text/plain;charset=UTF-8", "I'd like 1 or 2")), null);
});

test("a login that asks for 'any password but this one' is an attack, a price filter isn't", async () => {
  assert.equal(await attackInBody(send("application/json", `{"user":"admin","password":{"$ne":null}}`)), "database attack");
  assert.equal(await attackInBody(send("application/x-www-form-urlencoded", "user=admin&password[$ne]=x")), "database attack");
  assert.equal(await attackInBody(send("application/json", `{"filters":{"price":{"$gt":5}}}`)), null);
});

test("padding an attack doesn't hide it", async () => {
  const padding = "All work and no play makes Jack a dull boy. ".repeat(1000);
  assert.equal(await attackInBody(send("application/json", JSON.stringify({ padding, id: "' or 1=1" }))), "database attack");
});

test("big uploads and broken data are left alone", async () => {
  assert.equal(await attackInBody(send("application/octet-stream", "' or 1=1")), null);
  assert.equal(await attackInBody(send("multipart/form-data; boundary=x", "' or 1=1")), null);
  assert.equal(await attackInBody(send("application/json", JSON.stringify("x".repeat(200_000) + "' or 1=1"))), null);
  assert.equal(await attackInBody(send("application/json", "{broken")), null);
  assert.equal(await attackInBody(new Request("https://example.com/", { method: "DELETE" })), null);
});

test("hacking tools give themselves away by name, look-alikes don't", () => {
  for (const agent of ["sqlmap/1.8#stable (https://sqlmap.org)", "Mozilla/5.0 (compatible; Nmap Scripting Engine)", "Nuclei - Open-source"]) {
    assert.equal(isHackingTool(agent), true, agent);
  }
  for (const agent of ["python-httpx/0.27", "curl/8.7", "Mozilla/5.0 (Windows NT 10.0) Chrome/140", "Burpee-Seeds-App/2"]) {
    assert.equal(isHackingTool(agent), false, agent);
  }
});

test("visitors are described in plain words", () => {
  assert.equal(visitorKind("Mozilla/5.0 (Windows NT 10.0)", true), "AI agent");
  assert.equal(visitorKind("sqlmap/1.8", false), "Hacking tool");
  assert.equal(visitorKind("Mozilla/5.0 (Windows NT 10.0)", false), "Browser");
  assert.equal(visitorKind("Mozilla/5.0 (compatible; SomeBot/1.0)", false), "Script");
  assert.equal(visitorKind("curl/8.7", false), "Script");
});

test("reading stops as soon as there is too much", async () => {
  assert.equal(await readText(send("text/plain", "hello"), 5), "hello");
  assert.equal(await readText(send("text/plain", "hello!"), 5), null);
  assert.equal(await readText(new Request("https://example.com/"), 5), "");
});
