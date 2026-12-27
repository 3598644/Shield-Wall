// The shield's memory, shared by all your sites: who attacked, how far they got,
// who is blocked, and what the shield knows about each site.
//
// Privacy: an attacker's address is kept for 30 days. Everyone else is only
// ever stored as a scrambled code, for about a day.

import type { Act } from "./decoys.ts";
import { visitorKind } from "./inspect.ts";
import { blockUntil, HOUR, score, type Signal } from "./rules.ts";

export type Value = string | number | null;
export type Row = Record<string, Value>;
/** Runs one SQL statement and returns its rows. */
export type Sql = (query: string, ...values: Value[]) => Row[];

export interface Visit {
  ip: string;
  agent: string;
  country: string;
  network: string;
}

/** What the shield found out by asking a site. See site.ts. */
export interface Facts {
  /** Where the fake admin area goes, so it never covers a real one. */
  admin: string;
  /** What the site says about addresses it doesn't have. Null if it plainly says "not found". */
  blank: string | null;
}

export interface CheckResult {
  name: string;
  /** What is wrong, in plain words, or null if all is well. */
  problem: string | null;
}

/** One protected site, as stored. */
interface SiteRecord {
  firstAt: number;
  lastAt: number;
  checkedAt: number;
  /** Someone has visited it over https, so visitors on http can be sent there. */
  secure: boolean;
  /** Nothing can be sent to the site. */
  locked: boolean;
  /** Addresses the owner told the shield to leave alone. */
  alone: string[];
  facts: Facts | null;
  checks: (CheckResult & { at: number })[];
}

export interface SiteState extends Pick<SiteRecord, "secure" | "alone" | "facts"> {
  /** The regular check is due, and whoever asked should run it. */
  checkDue: boolean;
}

export type Entry = "ok" | "blocked" | "locked" | "guessed_out";
export type News = "trapped" | "agent";

export interface Intruder {
  id: string;
  ip: string;
  country: string;
  network: string;
  agent: string;
  kind: string;
  firstAt: number;
  lastAt: number;
  hits: number;
  /** 1 looked around, 2 took the bait, 3 got into the fake area, 4 read fake customers. */
  depth: number;
  loot: number;
  blockedUntil: number;
  /** What they did, oldest first. A step repeated in a row is one entry with a count. */
  trail: { at: number; site: string; signal: Signal; note: string; times: number }[];
}

export interface SiteReport extends Pick<SiteRecord, "firstAt" | "lastAt" | "locked" | "alone" | "checks"> {
  host: string;
  /** Intruders seen on this site in the last 30 days. */
  intruders: number;
}

export interface Report {
  now: number;
  totals: {
    /** How many intruders got at least this deep, from depth 1 to 4. */
    reached: number[];
    trappedToday: number;
    blockedNow: number;
    loot: number;
  };
  sites: SiteReport[];
  intruders: Intruder[];
}

const MINUTE = HOUR / 60;
const DAY = 24 * HOUR;
const KEEP_ATTACKS = 30 * DAY;
const KEEP_OTHERS = DAY;
const SESSION_LENGTH = 30 * DAY;
const CHECK_EVERY = 6 * HOUR;
const MOST_SITES = 100;
/** Wrong sign-ins in an hour that close one address to one visitor. */
const WRONG_SIGN_INS = 30;
const NOTE_EVERY = 10;
/** Counted one by one up to here. After that the owner's page says "200 or more", which saves storage. */
export const DETAILED_HITS = 200;
const ALERTS_PER_HOUR = 6;
const WRONG_KEYS_PER_HOUR = 10;
const OWNER_PAGE = "owner's page";

// These two are never thrown away.
const LASTING = [
  "create table if not exists meta (name text primary key, value text) without rowid",
  "create table if not exists sites (host text primary key, data text not null) without rowid",
];
const TABLES = [
  `create table if not exists clients (
     id text primary key, ip text, country text, network text, agent text,
     first_at integer not null, last_at integer not null, hits integer not null default 1,
     bait text not null, depth integer not null default 0, loot integer not null default 0,
     ai integer not null default 0, blocks integer not null default 0,
     blocked_until integer not null default 0, cleared_at integer not null default 0
   ) without rowid`,
  "create index if not exists clients_by_key on clients (bait)",
  "create index if not exists clients_by_note on clients (substr(bait, 23))",
  `create table if not exists events (
     client text not null, n integer not null, at integer not null, site text not null, signal text not null,
     note text not null, times integer not null default 1, primary key (client, n)
   ) without rowid`,
  `create table if not exists uses (
     client text not null, what text not null, at integer not null, times integer not null default 1,
     primary key (client, what, at)
   ) without rowid`,
  "create table if not exists sessions (hash text primary key, expires integer not null) without rowid",
];

/** One visitor, as stored. The address is only kept for attackers. */
interface Client {
  id: string;
  ip: string | null;
  country: string | null;
  network: string | null;
  agent: string | null;
  first_at: number;
  last_at: number;
  hits: number;
  /** The code that marks everything this visitor is given: key, password, cookie and note. */
  bait: string;
  depth: number;
  loot: number;
  ai: number;
  /** How many times they've been blocked. */
  blocks: number;
  blocked_until: number;
  /** Anything before this was forgiven by the owner. */
  cleared_at: number;
}

export class Ledger {
  private sql: Sql;
  private clock: () => number;
  private salt: string;

  constructor(sql: Sql, clock: () => number = Date.now) {
    this.sql = sql;
    this.clock = clock;
    for (const table of LASTING) sql(table);
    const layout = TABLES.join("\n");
    if (this.read("tables") !== layout) {
      // First run, or an update changed the tables. Old records can't be read, so start fresh.
      for (const table of TABLES) sql(`drop table if exists ${table.match(/exists (\w+)/)![1]}`);
      for (const table of TABLES) sql(table);
      this.write("tables", layout);
    }
    this.salt = this.read("salt") ?? this.write("salt", randomHex(32));
  }

  // ---------------------------------------------------------------- visitors

  /** Records one step into the trap, and decides whether it lets them in. */
  async step(visit: Visit, host: string, act: Act): Promise<{ bait: string; inside: boolean; news?: News }> {
    const id = await this.scramble(visit.ip);
    const now = this.clock();
    const client = this.load(id) ?? newClient(id, now);

    const owner = act.proof ? this.ownerOf(act.proof) : null;
    const inside = owner !== null || act.opened === true;
    const { signal, note, loot = 0 } = inside ? act.inside : act.outside;
    const depth = Math.max(client.depth, inside && loot > 0 ? 4 : (DEPTH[signal] ?? 1));
    const ai = client.ai || signal === "agent" ? 1 : 0;
    if (this.heardEnough(client, now) && depth === client.depth && ai === client.ai) return { bait: client.bait, inside };

    let news: News | undefined;
    if (client.depth < 3 && depth >= 3) news = "trapped";
    if (ai && !client.ai) news = "agent";
    Object.assign(client, { depth, ai, loot: client.loot + (inside ? loot : 0) });
    const from = owner && owner !== id ? " (it was given to a different address)" : "";
    this.record(client, visit, host, signal, note + from, now);
    return { bait: client.bait, inside, news };
  }

  /** Records something suspicious outside the trap. */
  async note(visit: Visit, host: string, signal: Signal, note: string): Promise<void> {
    const id = await this.scramble(visit.ip);
    const now = this.clock();
    const client = this.load(id) ?? newClient(id, now);
    if (this.heardEnough(client, now)) return;
    client.depth = Math.max(client.depth, 1);
    this.record(client, visit, host, signal, note, now);
  }

  /** May this visitor send something to this address? Also returns what's known about the site. */
  async enter(ip: string, host: string, path: string, secure: boolean): Promise<{ entry: Entry; site: SiteState }> {
    const id = await this.scramble(ip);
    const site = this.site(host, secure);
    return { entry: this.entryFor(id, host, path), site };
  }

  private entryFor(id: string, host: string, path: string): Entry {
    const [client] = this.sql("select blocked_until from clients where id = ?", id);
    if (client && Number(client.blocked_until) > this.clock()) return "blocked";
    if (this.loadSite(host)?.locked) return "locked";
    return this.usesThisHour(id, host + path) >= WRONG_SIGN_INS ? "guessed_out" : "ok";
  }

  /** The site refused a sign-in. One is a typo, ten are worth a note, and thirty close the address to this visitor. */
  async refused(visit: Visit, host: string, path: string): Promise<void> {
    const id = await this.scramble(visit.ip);
    this.countUse(id, host + path);
    this.countUse(id, "sign-ins");
    if (this.usesThisHour(id, "sign-ins") % NOTE_EVERY === 0) {
      await this.note(visit, host, "guessing", `Got a sign-in wrong ${NOTE_EVERY} times on ${path}`);
    }
  }

  /** Lifts any block on an address, such as the owner's own after they tested the trap. */
  async forgive(ip: string): Promise<void> {
    const id = await this.scramble(ip);
    if ((this.load(id)?.blocked_until ?? 0) > this.clock()) this.unblock(id);
  }

  unblock(id: string): void {
    this.sql("update clients set blocked_until = 0, blocks = 0, cleared_at = ? where id = ?", this.clock(), id);
  }

  // ------------------------------------------------------------------- sites

  /** What's known about a site. The first visit adds it to the list. */
  site(host: string, secure: boolean): SiteState {
    const now = this.clock();
    const known = this.loadSite(host);
    const site = known ?? newSite(now);
    const checkDue = now - site.checkedAt > CHECK_EVERY;
    if (!known || checkDue || (secure && !site.secure) || now - site.lastAt > HOUR) {
      this.saveSite(host, { ...site, lastAt: now, secure: site.secure || secure, checkedAt: checkDue ? now : site.checkedAt });
    }
    return { secure: site.secure || secure, alone: site.alone, facts: site.facts, checkDue };
  }

  learn(host: string, facts: Facts): void {
    this.changeSite(host, { facts });
  }

  lock(host: string, locked: boolean): void {
    this.changeSite(host, { locked });
  }

  leaveAlone(host: string, alone: string[]): void {
    this.changeSite(host, { alone });
  }

  /** Makes the next visit run the regular check. */
  checkSoon(host: string): void {
    this.changeSite(host, { checkedAt: 0 });
  }

  forget(host: string): void {
    this.sql("delete from sites where host = ?", host);
  }

  /** Saves a site's check results and returns the ones that just broke or just recovered. */
  saveChecks(host: string, results: CheckResult[]): CheckResult[] {
    const now = this.clock();
    const before = new Map(this.loadSite(host)?.checks.map((check) => [check.name, check.problem]));
    this.changeSite(host, { checks: results.map(({ name, problem }) => ({ name, problem: problem && clip(problem), at: now })) });
    return results.filter(({ name, problem }) => (problem === null) !== ((before.get(name) ?? null) === null));
  }

  // -------------------------------------------------------------- the owner

  report(): Report {
    const now = this.clock();
    const [totals] = this.sql(
      `select count(*) as d1, sum(depth >= 2) as d2, sum(depth >= 3) as d3, sum(depth >= 4) as d4,
              sum(depth >= 3 and last_at > ?) as today, sum(blocked_until > ?) as blocked, sum(loot) as loot
       from clients where ip is not null`,
      now - DAY,
      now,
    );
    const intruders = this.sql(
      "select * from clients where ip is not null order by depth >= 3 desc, last_at desc limit 25",
    ) as unknown as Client[];
    const seenOn = new Map(
      this.sql(
        `select site, count(distinct client) as n from events
         where client in (select id from clients where ip is not null) group by site`,
      ).map((row) => [String(row.site), Number(row.n)]),
    );
    return {
      now,
      totals: {
        reached: [totals.d1, totals.d2, totals.d3, totals.d4].map(Number),
        trappedToday: Number(totals.today),
        blockedNow: Number(totals.blocked),
        loot: Number(totals.loot),
      },
      sites: this.sql("select host, data from sites order by host").map((row) => {
        const { firstAt, lastAt, locked, alone, checks } = JSON.parse(String(row.data)) as SiteRecord;
        const host = String(row.host);
        return { host, firstAt, lastAt, locked, alone, checks, intruders: seenOn.get(host) ?? 0 };
      }),
      intruders: intruders.map((c) => ({
        id: c.id,
        ip: c.ip ?? "",
        country: c.country ?? "",
        network: c.network ?? "",
        agent: c.agent ?? "",
        kind: visitorKind(c.agent ?? "", c.ai === 1),
        firstAt: c.first_at,
        lastAt: c.last_at,
        hits: c.hits,
        depth: c.depth,
        loot: c.loot,
        blockedUntil: c.blocked_until,
        trail: this.sql("select at, site, signal, note, times from events where client = ? order by n desc limit 30", c.id)
          .reverse()
          .map((e) => ({
            at: Number(e.at),
            site: String(e.site),
            signal: e.signal as Signal,
            note: String(e.note),
            times: Number(e.times),
          })),
      })),
    };
  }

  /** The address of the owner's page, for links in alerts. Known once the owner has signed in. */
  get home(): string | null {
    return this.read("home");
  }
  set home(address: string) {
    this.write("home", address);
  }

  /** Limits alerts to a handful an hour, so an attack can't flood the owner's phone. */
  mayAlert(): boolean {
    const now = this.clock();
    const recent = (JSON.parse(this.read("alerts") ?? "[]") as number[]).filter((at) => at > now - HOUR);
    if (recent.length >= ALERTS_PER_HOUR) return false;
    this.write("alerts", JSON.stringify([...recent, now]));
    return true;
  }

  /**
   * Signs the owner in and starts their session. Ten wrong keys in an hour lock an
   * address out: `lockedOut` is true for the tenth. Signing in lifts any block on
   * the owner's own address.
   */
  async signIn(visit: Visit, correct: boolean): Promise<{ session: string | null; lockedOut: boolean }> {
    const id = await this.scramble(visit.ip);
    const wrong = this.usesThisHour(id, OWNER_PAGE);
    if (wrong >= WRONG_KEYS_PER_HOUR) return { session: null, lockedOut: false };
    if (!correct) {
      this.countUse(id, OWNER_PAGE);
      const lockedOut = wrong + 1 === WRONG_KEYS_PER_HOUR;
      if (lockedOut) await this.note(visit, "", "login", `Tried ${WRONG_KEYS_PER_HOUR} wrong keys on this page`);
      return { session: null, lockedOut };
    }
    this.unblock(id);
    const session = randomHex(32);
    this.sql("insert into sessions (hash, expires) values (?, ?)", await sha256(session), this.clock() + SESSION_LENGTH);
    return { session, lockedOut: false };
  }

  async hasSession(token: string): Promise<boolean> {
    const rows = this.sql("select 1 as yes from sessions where hash = ? and expires > ?", await sha256(token), this.clock());
    return rows.length > 0;
  }

  async closeSession(token: string): Promise<void> {
    this.sql("delete from sessions where hash = ?", await sha256(token));
  }

  /** Forgets everything that has passed its keep-by date. */
  tidy(): void {
    const now = this.clock();
    this.sql("delete from clients where last_at < ? or (ip is null and last_at < ?)", now - KEEP_ATTACKS, now - KEEP_OTHERS);
    this.sql("delete from events where at < ? or client not in (select id from clients)", now - KEEP_ATTACKS);
    this.sql("delete from uses where at <= ?", now - HOUR);
    this.sql("delete from sessions where expires <= ?", now);
    for (const { host, lastAt, locked, alone } of this.report().sites) {
      if (lastAt < now - KEEP_ATTACKS && !locked && alone.length === 0) this.forget(host);
    }
  }

  // ------------------------------------------------------------------ inside

  private load(id: string): Client | undefined {
    return (this.sql("select * from clients where id = ?", id) as unknown as Client[])[0];
  }

  private save(client: Client): void {
    const fields = Object.keys(client) as (keyof Client)[];
    const changing = fields.filter((field) => !["id", "bait", "first_at", "cleared_at"].includes(field));
    this.sql(
      `insert into clients (${fields.join(", ")}) values (${fields.map(() => "?").join(", ")})
       on conflict (id) do update set ${changing.map((field) => `${field} = excluded.${field}`).join(", ")}`,
      ...fields.map((field) => client[field]),
    );
  }

  /**
   * After this many hits from a blocked attacker the story is clear. One more a
   * minute keeps them blocked, and the rest would only fill the storage.
   */
  private heardEnough(client: Client, now: number): boolean {
    return client.hits >= DETAILED_HITS && client.blocked_until > now && now - client.last_at < MINUTE;
  }

  /** Saves what a visitor just did, and blocks them once it adds up. */
  private record(client: Client, visit: Visit, host: string, signal: Signal, note: string, now: number): void {
    const blocked = client.blocked_until > now;
    if (!blocked || client.hits < DETAILED_HITS) this.addToTrail(client.id, host, signal, clip(note), now);
    if (blocked) {
      // Still at it: the block can't run out while the attack goes on.
      client.blocked_until = Math.max(client.blocked_until, now + HOUR);
    } else {
      const recent = this.sql(
        "select signal, at, times from events where client = ? and at >= ? and at > ?",
        client.id,
        now - HOUR,
        client.cleared_at,
      ) as unknown as { signal: Signal; at: number; times: number }[];
      const until = blockUntil(score(recent, now), client.blocks, now);
      if (until) Object.assign(client, { blocked_until: until, blocks: client.blocks + 1 });
    }
    // One guess at an old address could be anyone following an old link, so nothing that names them is kept.
    if (signal !== "guess" || client.ip !== null || client.blocked_until > now) {
      const { ip, country, network, agent } = visit;
      Object.assign(client, { ip: clip(ip), country: clip(country), network: clip(network), agent: clip(agent) });
    }
    this.save({ ...client, hits: client.hits + 1, last_at: now });
  }

  private addToTrail(id: string, site: string, signal: Signal, note: string, now: number): void {
    const [last] = this.sql("select n, at, site, signal, note from events where client = ? order by n desc limit 1", id);
    const same = last && last.site === site && last.signal === signal && last.note === note;
    if (same && now - Number(last.at) < HOUR) {
      this.sql("update events set times = times + 1, at = ? where client = ? and n = ?", now, id, last.n);
    } else {
      const n = last ? Number(last.n) + 1 : 1;
      this.sql("insert into events (client, n, at, site, signal, note) values (?, ?, ?, ?, ?, ?)", id, n, now, clip(site), signal, note);
    }
  }

  /** Whose marked key is this? Accepts the key, the fake password part, or the hidden note part. */
  private ownerOf(proof: string): string | null {
    const [row] =
      proof.length === 32
        ? this.sql("select id from clients where bait = ?", proof)
        : this.sql(
            `select id from clients where bait >= ? and bait < ?
             union all select id from clients where substr(bait, 23) = ? limit 1`,
            proof,
            `${proof}g`, // the first text after every key that starts this way
            proof,
          );
    return row ? String(row.id) : null;
  }

  private usesThisHour(id: string, what: string): number {
    const since = this.clock() - HOUR;
    const [{ n }] = this.sql("select sum(times) as n from uses where client = ? and what = ? and at > ?", id, clip(what), since);
    return Number(n);
  }

  private countUse(id: string, what: string): void {
    this.sql(
      `insert into uses (client, what, at) values (?, ?, ?)
       on conflict (client, what, at) do update set times = times + 1`,
      id,
      clip(what),
      this.clock(),
    );
  }

  private loadSite(host: string): SiteRecord | null {
    const [row] = this.sql("select data from sites where host = ?", host);
    return row ? (JSON.parse(String(row.data)) as SiteRecord) : null;
  }

  private changeSite(host: string, change: Partial<SiteRecord>): void {
    this.saveSite(host, { ...(this.loadSite(host) ?? newSite(this.clock())), ...change });
  }

  private saveSite(host: string, site: SiteRecord): void {
    // A site that answers to any name could otherwise be used to fill the memory.
    const [{ n }] = this.sql("select count(*) as n from sites where host <> ?", host);
    if (Number(n) >= MOST_SITES) return;
    this.sql(
      "insert into sites (host, data) values (?, ?) on conflict (host) do update set data = excluded.data",
      host,
      JSON.stringify(site),
    );
  }

  private scramble(ip: string): Promise<string> {
    return sha256(this.salt + ip);
  }

  private read(name: string): string | null {
    const [row] = this.sql("select value from meta where name = ?", name);
    return row ? String(row.value) : null;
  }

  private write(name: string, value: string): string {
    this.sql("insert into meta (name, value) values (?, ?) on conflict (name) do update set value = excluded.value", name, value);
    return value;
  }
}

function newClient(id: string, now: number): Client {
  return {
    id, ip: null, country: null, network: null, agent: null, first_at: now, last_at: now, hits: 0,
    bait: randomHex(16), depth: 0, loot: 0, ai: 0, blocks: 0, blocked_until: 0, cleared_at: 0,
  };
}

function newSite(now: number): SiteRecord {
  return { firstAt: now, lastAt: now, checkedAt: 0, secure: false, locked: false, alone: [], facts: null, checks: [] };
}

/** How far into the trap each act counts as getting. */
const DEPTH: Partial<Record<Signal, number>> = { bait_taken: 2, login: 2, agent: 2, bait_used: 3 };

function clip(text: string): string {
  return text.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 200);
}

function randomHex(bytes: number): string {
  return [...crypto.getRandomValues(new Uint8Array(bytes))].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
