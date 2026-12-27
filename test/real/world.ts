// Runs the real thing on this computer: Cloudflare's own runtime with the finished
// Worker in it, and an ordinary website behind it.

import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request, type IncomingHttpHeaders, type IncomingMessage, type OutgoingHttpHeaders, type RequestListener, type Server } from "node:http";
import { type AddressInfo, connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ROOT = join(import.meta.dirname, "../..");
export const HOME = "shield-wall.example.workers.dev";
export const KEY = "correct horse battery staple";

export interface Answer {
  status: number;
  headers: IncomingHttpHeaders;
  rawHeaders: string[];
  body: Buffer;
  text: string;
}

interface Ask {
  host?: string;
  method?: string;
  headers?: OutgoingHttpHeaders;
  body?: string | Buffer;
  /** The visitor's address. */
  from?: string;
  /** What Cloudflare adds about a visitor, such as their country. */
  cf?: object;
  secure?: boolean;
}

const portOf = (server: Server) => (server.address() as AddressInfo).port;
const listen = (server: Server) => new Promise<void>((done) => server.listen(0, "127.0.0.1", done));

async function freePort(): Promise<number> {
  const server = createServer();
  await listen(server);
  const port = portOf(server);
  await new Promise((done) => server.close(done));
  return port;
}

function build(folder: string): void {
  execFileSync(join(ROOT, "node_modules/.bin/wrangler"), ["deploy", "--dry-run", "--outdir", folder], {
    cwd: ROOT,
    stdio: ["ignore", "ignore", "inherit"],
    env: { ...process.env, WRANGLER_SEND_METRICS: "false", WRANGLER_HIDE_BANNER: "true" },
  });
}

const { compatibility_date: date, compatibility_flags: flags } = JSON.parse(
  readFileSync(join(ROOT, "wrangler.jsonc"), "utf8").replace(/^\s*\/\/.*$/gm, ""),
) as { compatibility_date: string; compatibility_flags: string[] };

const settings = (sitePort: number, port: number) => `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "shield", worker = (
      modules = [(name = "index.js", esModule = embed "index.js")],
      compatibilityDate = "${date}",
      compatibilityFlags = ${JSON.stringify(flags)},
      bindings = [(name = "SHIELD_KEY", text = "${KEY}")],
      durableObjectNamespaces = [(className = "ShieldStore", uniqueKey = "shield", enableSql = true)],
      durableObjectStorage = (localDisk = "memory"),
      globalOutbound = "site",
    )),
    (name = "site", external = (address = "127.0.0.1:${sitePort}", http = (forwardedProtoHeader = "x-scheme"))),
    (name = "memory", disk = (path = "memory", writable = true)),
  ],
  sockets = [(name = "front", address = "127.0.0.1:${port}", http = (forwardedProtoHeader = "x-scheme", cfBlobHeader = "x-cf"), service = "shield")],
);`;

export async function startWorld(site: Server | RequestListener) {
  const server = typeof site === "function" ? createServer(site) : site;
  await listen(server);
  const folder = mkdtempSync(join(tmpdir(), "shield-wall-"));
  execFileSync("mkdir", [join(folder, "memory")]);
  build(folder);
  const port = await freePort();
  writeFileSync(join(folder, "config.capnp"), settings(portOf(server), port));
  let log = "";
  let runtime = start();

  function start() {
    const child = spawn(join(ROOT, "node_modules/.bin/workerd"), ["serve", "config.capnp"], { cwd: folder });
    child.stdout.on("data", (text) => (log += text));
    child.stderr.on("data", (text) => (log += text));
    return child;
  }

  async function ready(): Promise<void> {
    for (let i = 0; i < 200; i++) {
      const open = await new Promise<boolean>((done) => {
        const socket = connect(port, "127.0.0.1", () => (socket.destroy(), done(true)));
        socket.on("error", () => done(false));
      });
      if (open) return;
      await new Promise((done) => setTimeout(done, 50));
    }
    throw new Error(`The runtime did not start:\n${log}`);
  }

  async function stop(): Promise<void> {
    const gone = new Promise((done) => runtime.once("exit", done));
    runtime.kill("SIGKILL");
    await gone;
  }

  const send = (to: number) => (path: string, options: Ask = {}) => ask(to, path, options);
  await ready();
  return {
    port,
    sitePort: portOf(server),
    /** Straight to the website, without the shield. */
    direct: send(portOf(server)),
    /** Through the shield, like a visitor. */
    visit: send(port),
    log: () => log,
    restart: async () => {
      await stop();
      runtime = start();
      await ready();
    },
    close: async () => {
      await stop();
      server.closeAllConnections();
      server.close();
      rmSync(folder, { recursive: true });
    },
  };
}

/** Sends one request without touching it, and returns the answer exactly as it came. */
function ask(port: number, path: string, { host = "shop.example", method = "GET", headers = {}, body, from = "198.51.100.7", cf = {}, secure = true }: Ask) {
  return new Promise<Answer>((done, fail) => {
    const sending = request(
      {
        host: "127.0.0.1",
        port,
        path,
        method,
        agent: false,
        headers: {
          host,
          "cf-connecting-ip": from,
          "x-scheme": secure ? "https" : "http",
          "x-cf": JSON.stringify(cf),
          "user-agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0",
          ...(body === undefined ? {} : { "content-length": Buffer.byteLength(body) }),
          ...headers,
        },
      },
      (answer: IncomingMessage) => {
        const chunks: Buffer[] = [];
        answer.on("data", (chunk: Buffer) => chunks.push(chunk));
        answer.on("error", fail);
        answer.on("end", () => {
          const whole = Buffer.concat(chunks);
          done({ status: answer.statusCode!, headers: answer.headers, rawHeaders: answer.rawHeaders, body: whole, text: whole.toString() });
        });
      },
    );
    sending.on("error", fail);
    sending.setTimeout(20_000, () => sending.destroy(new Error(`${method} ${path} took too long`)));
    sending.end(body);
  });
}
