import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { after, before, test } from "node:test";
import { WebSocketServer, WebSocket } from "ws";
import { shop } from "./site.ts";
import { type Answer, startWorld } from "./world.ts";

let world: Awaited<ReturnType<typeof startWorld>>;
before(async () => {
  const server = createServer((request, answer) => void shop(request, answer));
  const sockets = new WebSocketServer({ server, path: "/live" });
  sockets.on("connection", (socket) => socket.on("message", (data, isBinary) => socket.send(data, { binary: isBinary })));
  world = await startWorld(server);
  await world.visit("/"); // The first visit also sets off the regular check.
});
after(() => world?.close());

/** The answer's headers as the site sent them, without the ones that belong to a single connection. */
function headersOf({ rawHeaders }: Answer): string[] {
  const pairs = Array.from({ length: rawHeaders.length / 2 }, (_, i) => `${rawHeaders[i * 2].toLowerCase()}: ${rawHeaders[i * 2 + 1]}`);
  return pairs.filter((pair) => !/^(?:date|connection|keep-alive|transfer-encoding):/.test(pair)).sort();
}
const ADDED = ["strict-transport-security: max-age=31536000", "x-content-type-options: nosniff"];

const upload = randomBytes(5_000_000);
const form = { "content-type": "application/x-www-form-urlencoded" };
const CASES: [path: string, options?: Parameters<typeof world.visit>[1]][] = [
  ["/"],
  ["/", { method: "HEAD" }],
  ["/", { headers: { "accept-encoding": "gzip" } }],
  ["/", { headers: { "accept-encoding": "gzip, deflate, br, zstd" } }],
  ["/", { headers: { "if-none-match": '"home-1"' } }],
  ["/?utm_source=mail&q=it's+here&z=%C3%A9&empty=&flag"],
  ["/strict"],
  ["/style.css", { headers: { "accept-encoding": "gzip" } }],
  ["/style.css"],
  ["/big.bin"],
  ["/big.bin", { method: "HEAD" }],
  ["/big.bin", { headers: { range: "bytes=100-299" } }],
  ["/slow"],
  ["/events"],
  ["/echo?a=1&b=two%20words"],
  ["/echo", { method: "POST", headers: form, body: "name=Zo%C3%AB+O%27Brien&note=100%25+%26+more" }],
  ["/echo", { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer abc", cookie: "a=1; b=2" }, body: '{"a":[1,2,"it\'s"]}' }],
  ["/echo", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify("x".repeat(50_000)) }],
  ["/echo", { method: "PUT", headers: { "content-type": "image/png" }, body: upload }],
  ["/echo", { method: "POST", headers: { "content-type": "multipart/form-data; boundary=b" }, body: `--b\r\ncontent-disposition: form-data; name="f"\r\n\r\n${"y".repeat(20_000)}\r\n--b--\r\n` }],
  ["/echo", { method: "PATCH", headers: { "content-type": "application/json" }, body: "{}" }],
  ["/echo", { method: "DELETE" }],
  ["/echo", { method: "POST" }],
  ["/echo", { method: "OPTIONS", headers: { origin: "https://other.example", "access-control-request-method": "POST" } }],
  ["/login", { method: "POST", headers: form, body: "user=me&pass=secret" }],
  ["/moved"],
  ["/gone"],
  ["/empty"],
  ["/broken"],
  ["/nothing/here"],
  ["/nothing/here", { method: "HEAD" }],
  ["/api/internal/real"],
  ["/about.php"],
];

test("every answer gets through exactly as the site sent it", async (t) => {
  for (const [path, options = {}] of CASES) {
    const name = `${options.method ?? "GET"} ${path} ${JSON.stringify(options.headers ?? {})}`;
    await t.test(name, async () => {
      const [expected, actual] = await Promise.all([world.direct(path, options), world.visit(path, options)]);
      assert.equal(actual.status, expected.status, "status");
      const known = headersOf(expected);
      const isPage = expected.headers["content-type"]?.startsWith("text/html");
      const mayAdd = isPage ? ADDED.filter((added) => !known.some((own) => own.split(":")[0] === added.split(":")[0])) : [];
      assert.deepEqual(headersOf(actual), [...known, ...mayAdd].sort(), "headers");
      assert.ok(actual.body.equals(expected.body), "the same bytes");
    });
  }
});

test("a page that arrives in parts is passed on part by part", async () => {
  for (const path of ["/slow", "/events"]) {
    const { request } = await import("node:http");
    const gap = await new Promise<number>((done, fail) => {
      const headers = { host: "shop.example", "x-scheme": "https", "cf-connecting-ip": "198.51.100.7" };
      let first = 0;
      request({ host: "127.0.0.1", port: world.port, path, headers }, (answer) => {
        answer.once("data", () => (first = performance.now()));
        answer.on("end", () => done(performance.now() - first));
      }).on("error", fail).end();
    });
    assert.ok(gap > 400, `${path}: the first part was held back (${Math.round(gap)} ms before the end)`);
  }
});

test("live connections work", async () => {
  const headers = { host: "shop.example", "x-scheme": "https", "cf-connecting-ip": "198.51.100.7" };
  const socket = new WebSocket(`ws://127.0.0.1:${world.port}/live`, { headers });
  const reply = await new Promise<string>((done, fail) => {
    socket.on("open", () => socket.send("hello"));
    socket.on("message", (data) => done(String(data)));
    socket.on("error", fail);
    setTimeout(() => fail(new Error("no reply")), 5000).unref();
  });
  socket.terminate();
  assert.equal(reply, "hello");
});

test("nothing went wrong along the way", () => {
  assert.doesNotMatch(world.log(), /error|failed|uncaught|exception/i);
});
