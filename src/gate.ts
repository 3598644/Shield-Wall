// The front door. Every request to a protected site comes through here:
//   an ordinary visit        -> straight to the site
//   an attack                -> refused, and it never reaches the site
//   an address nobody opens  -> noted, and some lead into the trap (decoys.ts)
//   something being sent     -> only from visitors who aren't blocked
//
// If the shield or its memory breaks, the site keeps working without it.

import { checkSite } from "./checks.ts";
import { plan, render, type Act, type DecoyKind } from "./decoys.ts";
import { peopleOf } from "./fakes.ts";
import { attackInAddress, attackInBody, clientAddress, isHackingTool } from "./inspect.ts";
import type { CheckResult, Entry, Facts, SiteState, Visit } from "./ledger.ts";
import { ADMIN, isAlone, kindOf, SPARE_ADMIN } from "./paths.ts";
import { refuse, type Refusal } from "./refusal.ts";
import type { Signal } from "./rules.ts";
import { isAbsent, learn, madeUpPath, protect, robots, type Ask } from "./site.ts";

export interface Env {
  /** Opens the owner's page. At least 16 characters. */
  SHIELD_KEY?: string;
  /** Where to send alerts: an ntfy, Discord or Slack address. Optional. */
  SHIELD_ALERT_URL?: string;
  /** Turns away floods before they cost anything. Set up in wrangler.jsonc. */
  SHIELD_LIMIT?: { limit(options: { key: string }): Promise<{ success: boolean }> };
}

export interface Context {
  waitUntil(work: Promise<unknown>): void;
}

/** The shield's memory, as seen from the front door. */
export interface Store {
  site(host: string, secure: boolean): Promise<SiteState>;
  enter(ip: string, host: string, path: string, secure: boolean): Promise<{ entry: Entry; site: SiteState }>;
  step(visit: Visit, host: string, act: Act): Promise<{ bait: string; inside: boolean }>;
  note(visit: Visit, host: string, signal: Signal, note: string): Promise<void>;
  refused(visit: Visit, host: string, path: string): Promise<void>;
  learn(host: string, facts: Facts): Promise<void>;
  saveChecks(host: string, results: CheckResult[]): Promise<void>;
  findKey(code: ReadableStream): Promise<string | null>;
}

export interface GateOptions {
  /** Sends a request to the real site. On a route, fetch() goes past this Worker to whatever is behind it. */
  ask?: Ask;
  now?: () => number;
  /** Slows every fake page down. All times are in ms. */
  delay?: number;
  /** How long to wait for the shield's memory. */
  patience?: number;
  /** How long to wait before asking a site that seems down a second time. */
  retryAfter?: number;
}

/** One request, and everything needed to deal with it. */
interface Trip {
  request: Request;
  url: URL;
  host: string;
  path: string;
  secure: boolean;
  sending: boolean;
  visit: Visit;
  ask: Ask;
  store: Store;
  env: Env;
  ctx: Context;
}

const MEET_EVERY = 5 * 60_000;
const UNKNOWN: Facts = { admin: SPARE_ADMIN, blank: null };
const SIGN_IN = /(?:^|[/_-])(?:log-?in|sign-?in|authenticate|xmlrpc)(?:[/.]|$)/i;

export function createGate<Ctx extends Context>(
  getStore: (ctx: Ctx) => Store,
  { ask: reach = (request) => fetch(request), now = Date.now, delay = 1200, patience = 2000, retryAfter = 5000 }: GateOptions = {},
) {
  /** When each site last reported for duty. Saves asking the memory on every visit. */
  const met = new Map<string, number>();

  async function handle(trip: Trip): Promise<Response> {
    const { request, url, host, path, secure, sending, visit, ask, store } = trip;
    if (/^\/(?:\.well-known|cdn-cgi)\//.test(path)) return ask(request);

    const tool = isHackingTool(visit.agent);
    let attack = attackInAddress(url);
    const tripwire = kindOf(path, ADMIN) ?? kindOf(path, SPARE_ADMIN);
    if (secure && !sending && !tool && !attack && !tripwire && path !== "/robots.txt") {
      meet(trip);
      return protect(await ask(request), secure);
    }

    if (await isFlood(trip)) return refuse(request, "too_fast");
    const { entry, site } = await soon(store.enter(visit.ip, host, path, secure)).catch((error: unknown) => {
      console.error("The shield's memory did not answer:", error);
      return { entry: "ok" as Entry, site: { secure: false, alone: [], facts: null, checkDue: false } as SiteState };
    });
    if (site.checkDue) trip.ctx.waitUntil(check(trip));
    if (isAlone(path, site.alone)) return ask(request);
    if (!secure && !sending && site.secure) return toHttps(url);

    const facts = site.facts ?? (tripwire || path === "/robots.txt" ? await learnNow(trip) : UNKNOWN);
    if (path === "/robots.txt" && request.method === "GET") return robots(await ask(request), facts.admin);

    if (sending && entry === "ok") attack ??= await attackInBody(request);
    const refusal: Refusal | null = attack || tool ? "blocked" : sending && entry !== "ok" ? entry : null;
    const kind = kindOf(path, facts.admin);
    if (kind === "secrets" || kind === "admin" || kind === "api") return trap(trip, kind, facts, refusal === null);

    if (attack) later(trip, store.note(visit, host, "attack", `Tried a ${attack} on ${path}`));
    else if (tool) later(trip, store.note(visit, host, "tool", `Opened ${path} with a hacking tool`));
    if (refusal) return refuse(request, refusal);
    if (kind === "private") {
      later(trip, store.note(visit, host, "probe", `Looked for ${path}`));
      return missingPage(trip);
    }

    const answer = await ask(request);
    if (kind && (await isAbsent(answer, request, facts.blank, ask))) {
      later(trip, store.note(visit, host, kind, `Looked for ${path}`));
    } else {
      watchSignIn(trip, answer);
    }
    return protect(answer, secure);
  }

  /** A decoy address: if the site has nothing there itself, show whatever the intruder has "earned" and write it down. */
  async function trap(trip: Trip, kind: DecoyKind, facts: Facts, mayAsk: boolean): Promise<Response> {
    const { request, url, host, visit, ask, store } = trip;
    const copy = copyOf(request);
    let own: Response | null = null;
    if (kind !== "secrets" && mayAsk) {
      own = await ask(request);
      if (!(await isAbsent(own, request, facts.blank, ask))) {
        watchSignIn(trip, own);
        return protect(own, trip.secure);
      }
    }
    const people = peopleOf(host);
    const act = await plan(copy, kind, facts.admin, people);
    let step: { bait: string; inside: boolean };
    try {
      step = await soon(store.step(visit, host, act));
    } catch (error) {
      console.error("The shield's memory did not answer, so the decoy stayed hidden:", error);
      return own ?? missingPage(trip);
    }
    own?.body?.cancel().catch(() => {});
    await new Promise((done) => setTimeout(done, delay));
    const name = host.replace(/^www\./, "");
    return render(step.inside ? act.inside : act.outside, { site: name, origin: url.origin, admin: facts.admin, people, bait: step.bait });
  }

  /** Counts wrong sign-ins. Some sites answer with an error code, others show the form again. */
  function watchSignIn(trip: Trip, { status, headers }: Response): void {
    const { sending, path, store, visit, host } = trip;
    const formAgain = status === 200 && SIGN_IN.test(path) && /^(?:text\/html|(?:text|application)\/xml)\b/i.test(headers.get("content-type") ?? "");
    if (sending && (status === 401 || status === 403 || formAgain)) later(trip, store.refused(visit, host, path));
  }

  /** The site's own "not found" page, so a hidden file looks like any other missing one. */
  function missingPage({ request, url, ask }: Trip): Promise<Response> {
    const headers = new Headers();
    for (const name of ["accept", "accept-language", "cookie", "user-agent"]) {
      const value = request.headers.get(name);
      if (value) headers.set(name, value);
    }
    return ask(new Request(url.origin + madeUpPath(), { headers }));
  }

  /** Puts a site on the owner's list, and runs its regular check when that's due. */
  function meet(trip: Trip): void {
    const { host, store, ctx } = trip;
    if (now() - (met.get(host) ?? 0) < MEET_EVERY) return;
    if (met.size >= 200) met.clear();
    met.set(host, now());
    const work = soon(store.site(host, true)).then((site) => (site.checkDue ? check(trip) : undefined));
    ctx.waitUntil(work.catch((error: unknown) => console.error("The shield's memory did not answer:", error)));
  }

  async function check({ url, host, ask, store }: Trip): Promise<void> {
    try {
      const facts = await learn(url.origin, ask);
      if (facts) await store.learn(host, facts);
      await store.saveChecks(host, await checkSite(url.origin, ask, (code) => store.findKey(code), retryAfter));
    } catch (error) {
      console.error("The regular check could not finish:", error);
    }
  }

  async function learnNow(trip: Trip): Promise<Facts> {
    const facts = await learn(trip.url.origin, trip.ask);
    if (facts) later(trip, trip.store.learn(trip.host, facts));
    return facts ?? UNKNOWN;
  }

  async function isFlood({ env, visit }: Trip): Promise<boolean> {
    return env.SHIELD_LIMIT ? !(await env.SHIELD_LIMIT.limit({ key: visit.ip })).success : false;
  }

  /** Gives up on the shield's memory if it takes too long. */
  function soon<T>(work: Promise<T>): Promise<T> {
    let timer: ReturnType<typeof setTimeout>;
    const timeout = new Promise<never>((_, fail) => {
      timer = setTimeout(() => fail(new Error("timed out")), patience);
    });
    return Promise.race([work, timeout]).finally(() => clearTimeout(timer));
  }

  /** Finishes work after the answer has gone out, so visitors never wait for it. */
  function later({ ctx }: Trip, work: Promise<unknown>): void {
    ctx.waitUntil(soon(work).catch((error: unknown) => console.error("The shield could not save a note:", error)));
  }

  return async function gate(request: Request, env: Env, ctx: Ctx): Promise<Response> {
    let sent = false;
    const ask: Ask = async (outgoing) => {
      if (outgoing === request) sent = true;
      try {
        return await reach(outgoing);
      } catch (error) {
        console.error("The site could not be reached:", error);
        return refuse(request, "unreachable");
      }
    };
    try {
      const url = new URL(request.url);
      return await handle({
        request,
        url,
        host: url.hostname,
        path: url.pathname,
        secure: url.protocol === "https:",
        sending: isSending(request),
        visit: visitOf(request),
        ask,
        store: getStore(ctx),
        env,
        ctx,
      });
    } catch (error) {
      console.error("The shield failed, so this request goes on without it:", error);
      return sent || request.bodyUsed ? refuse(request, "unreachable") : ask(request);
    }
  };
}

function isSending(request: Request): boolean {
  return !["GET", "HEAD", "OPTIONS"].includes(request.method) || request.headers.get("upgrade")?.toLowerCase() === "websocket";
}

/** Kept so the trap can still read a typed login after the site has seen the request. A big upload would fill the memory. */
function copyOf(request: Request): Request {
  const length = Number(request.headers.get("content-length") ?? Infinity);
  return length <= 8192 ? request.clone() : new Request(request.url, { method: request.method, headers: request.headers });
}

function toHttps(url: URL): Response {
  const target = new URL(url);
  target.protocol = "https:";
  return new Response(null, { status: 301, headers: { location: target.href } });
}

export function visitOf(request: Request): Visit {
  const { cf } = request as Request & { cf?: { country?: string; asOrganization?: string } };
  return {
    ip: clientAddress(request.headers),
    agent: request.headers.get("user-agent") ?? "",
    country: cf?.country ?? "",
    network: cf?.asOrganization ?? "",
  };
}
