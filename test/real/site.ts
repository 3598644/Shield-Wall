// An ordinary website with a bit of everything, to see that the shield leaves it all alone.

import { createHash } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { brotliCompressSync, gzipSync } from "node:zlib";

const HOME = `<!doctype html><title>Shop</title><h1>Welcome</h1>${"<p>Hello there.</p>".repeat(200)}`;
const BIG = Buffer.alloc(3_000_000, "0123456789abcdef");
const PAGE = { "content-type": "text/html; charset=utf-8" };

const wait = (ms: number) => new Promise((done) => setTimeout(done, ms));

export async function shop(request: IncomingMessage, answer: ServerResponse): Promise<void> {
  const url = new URL(request.url!, "http://site");
  const send = (status: number, headers: Record<string, string | string[] | number>, body: string | Buffer = "") => {
    if (status !== 304 && status !== 204) headers = { "content-length": Buffer.byteLength(body), ...headers };
    answer.writeHead(status, headers).end(request.method === "HEAD" ? undefined : body);
  };
  const accepts = String(request.headers["accept-encoding"] ?? "");
  switch (url.pathname) {
    case "/": {
      const etag = '"home-1"';
      if (request.headers["if-none-match"] === etag) return send(304, { etag });
      const headers = { ...PAGE, etag, "cache-control": "max-age=60", "set-cookie": ["a=1; Path=/", "b=2; Path=/; HttpOnly"] };
      if (/\bbr\b/.test(accepts)) return send(200, { ...headers, "content-encoding": "br" }, brotliCompressSync(HOME));
      if (/\bgzip\b/.test(accepts)) return send(200, { ...headers, "content-encoding": "gzip" }, gzipSync(HOME));
      return send(200, headers, HOME);
    }
    case "/strict":
      return send(200, { ...PAGE, "strict-transport-security": "max-age=5", "x-content-type-options": "nosniff", "content-security-policy": "default-src 'self'" }, "strict");
    case "/style.css":
      return send(200, { "content-type": "text/css", etag: 'W/"css"', vary: "accept-encoding", ...(accepts.includes("gzip") ? { "content-encoding": "gzip" } : {}) }, accepts.includes("gzip") ? gzipSync("body{}") : "body{}");
    case "/big.bin": {
      const range = request.headers.range?.match(/^bytes=(\d+)-(\d+)$/);
      if (!range) return send(200, { "content-type": "application/octet-stream", "accept-ranges": "bytes" }, BIG);
      const [from, to] = [Number(range[1]), Number(range[2])];
      return send(206, { "content-type": "application/octet-stream", "content-range": `bytes ${from}-${to}/${BIG.length}` }, BIG.subarray(from, to + 1));
    }
    case "/slow":
      answer.writeHead(200, PAGE);
      answer.write("<p>first</p>");
      await wait(600);
      return void answer.end("<p>last</p>");
    case "/events":
      answer.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store" });
      answer.write("data: first\n\n");
      await wait(600);
      return void answer.end("data: last\n\n");
    case "/echo": {
      const hash = createHash("sha256");
      let length = 0;
      for await (const chunk of request) {
        hash.update(chunk as Buffer);
        length += (chunk as Buffer).length;
      }
      const { "content-type": type, "content-length": told, "transfer-encoding": encoding, cookie, authorization } = request.headers;
      // Cloudflare says "0" when nothing is sent, where a browser says nothing. It means the same.
      const size = told === "0" ? undefined : told;
      const seen = { method: request.method, query: url.search, length, sha256: hash.digest("hex"), type, size, encoding, cookie, authorization };
      return send(200, { "content-type": "application/json", "access-control-allow-origin": "*" }, JSON.stringify(seen));
    }
    case "/login":
      return send(302, { location: "/account", "set-cookie": ["sid=abc; Path=/; HttpOnly", "seen=1; Path=/"] });
    case "/moved":
      return send(301, { location: "https://elsewhere.example/x?y=1" });
    case "/gone":
      return send(410, PAGE, "gone");
    case "/empty":
      return send(204, {});
    case "/broken":
      return send(500, PAGE, "<h1>Something broke</h1>");
    case "/api/internal/real":
      return send(200, { "content-type": "application/json" }, '{"real":true}');
    default:
      return send(404, PAGE, `<h1>Nothing at ${url.pathname}</h1>`);
  }
}
