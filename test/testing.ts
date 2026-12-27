// Shared by the tests.

import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import type { Env, Store as GateStore } from "../src/gate.ts";
import type { HomeStore } from "../src/home.ts";
import { Keeper } from "../src/keeper.ts";
import { Ledger, type Sql } from "../src/ledger.ts";
import { createShield } from "../src/shield.ts";

type Store = GateStore & HomeStore;

/** A real database that lives in memory. */
export function memorySql(): Sql {
  const db = new DatabaseSync(":memory:");
  return (query, ...values) => db.prepare(query).all(...(values as SQLInputValue[])) as never;
}

/** Runs something that breaks on purpose, without its errors filling the test log. */
export async function quietly<T>(work: () => Promise<T>): Promise<T> {
  const real = console.error;
  console.error = () => {};
  try {
    return await work();
  } finally {
    console.error = real;
  }
}

export const SHOP = "https://shop.example";
export const PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15";

export const page = (text: string, status = 200, headers: Record<string, string> = {}) =>
  new Response(text, { status, headers: { "content-type": "text/html", ...headers } });

export type Site = (url: URL, request: Request) => Response | Promise<Response>;
/** A small site with a home page, a contact form and nothing else. */
export const SMALL: Site = async (url, request) => {
  if (url.pathname === "/") return page("home");
  if (url.pathname === "/contact") return page(request.method === "POST" ? `Thanks for: ${await request.text()}` : "contact form");
  return page("Nothing here", 404);
};

interface Setup {
  site?: Site;
  env?: Partial<Env>;
  /** Replaces parts of the shield's memory, to see what happens when they break. */
  store?: Partial<Store>;
  /** How long the shield waits for its memory. Long, so a slow computer can't fail a test. */
  patience?: number;
}

/** The whole shield in front of a stand-in site, with an in-memory database and a clock we control. */
export function wall({ site = SMALL, env = {}, store = {}, patience = 20_000 }: Setup = {}) {
  const clock = { now: 1_800_000_000_000 };
  const sql = memorySql();
  const keeper = new Keeper(new Ledger(sql, () => clock.now), "", async () => {});
  /** Every request that got through to the real site, in order. */
  const reached: string[] = [];
  const shield = createShield(() => withParts(keeper, store), {
    ask: async (request) => {
      const url = new URL(request.url);
      reached.push(`${request.method} ${url.pathname}${url.search}`);
      return site(url, request);
    },
    now: () => clock.now,
    delay: 0,
    patience,
    retryAfter: 0,
  });

  /** Sends one request and waits for everything it set in motion. */
  async function visit(path: string, init: RequestInit & { from?: string } = {}): Promise<Response> {
    const { from = "198.51.100.7", ...rest } = init;
    const headers = new Headers(rest.headers);
    headers.set("cf-connecting-ip", from);
    if (!headers.has("user-agent")) headers.set("user-agent", PHONE);
    const pending: Promise<unknown>[] = [];
    const request = new Request(new URL(path, SHOP), { redirect: "manual", ...rest, headers });
    const response = await shield(request, env, { waitUntil: (work) => void pending.push(work) });
    await Promise.all(pending);
    return response;
  }

  /** Sends a form the way a browser does. */
  const post = (path: string, fields: Record<string, string> = { a: "1" }, init: RequestInit & { from?: string } = {}) => {
    const body = new URLSearchParams(fields);
    const headers = { "content-length": String(body.toString().length), ...(init.headers as Record<string, string>) };
    return visit(path, { method: "POST", body, ...init, headers });
  };

  /** Opens the site once, so the first-visit check is out of the way. */
  const settle = async () => {
    await visit("/", { from: "192.0.2.200" });
    reached.length = 0;
  };

  return { visit, post, settle, clock, keeper, reached, sql, report: () => new Ledger(sql, () => clock.now).report() };
}

/** The same memory, with some of its parts replaced. */
function withParts(keeper: Keeper, parts: Partial<Store>): Store {
  return new Proxy(keeper, {
    get(target, name) {
      const part = parts[name as keyof Store] ?? target[name as keyof Keeper];
      return typeof part === "function" ? (part as () => unknown).bind(target) : part;
    },
  });
}
