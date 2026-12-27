// Runs next to the shield's memory: tells the owner about news, and carries out
// the buttons on their page. Lives in one Durable Object (see index.ts).

import { keyIn } from "./checks.ts";
import { renderDashboard } from "./dashboard.ts";
import type { Act } from "./decoys.ts";
import { readStart } from "./inspect.ts";
import type { CheckResult, Entry, Facts, Ledger, Report, SiteState, Visit } from "./ledger.ts";
import { NAME } from "./name.ts";
import type { Signal } from "./rules.ts";

export type OwnerAction =
  | { do: "sign_out" }
  | { do: "unblock"; id: string }
  | { do: "lock" | "unlock" | "check" | "forget"; host: string }
  | { do: "leave_alone"; host: string; list: string };

type Send = (url: string, init: RequestInit) => Promise<unknown>;

const LONGEST_SCRIPT = 4_000_000;
const MOST_ALONE = 50;

export class Keeper {
  private ledger: Ledger;
  private alertUrl: string | undefined;
  private send: Send;

  constructor(ledger: Ledger, alertUrl?: string, send: Send = (url, init) => fetch(url, init)) {
    this.ledger = ledger;
    this.alertUrl = alertUrl;
    this.send = send;
  }

  async site(host: string, secure: boolean): Promise<SiteState> {
    return this.ledger.site(host, secure);
  }

  async enter(ip: string, host: string, path: string, secure: boolean): Promise<{ entry: Entry; site: SiteState }> {
    return this.ledger.enter(ip, host, path, secure);
  }

  async step(visit: Visit, host: string, act: Act): Promise<{ bait: string; inside: boolean }> {
    const { bait, inside, news } = await this.ledger.step(visit, host, act);
    if (news === "agent") {
      this.tellOwner(host, "Caught an AI agent. It read a hidden note on a fake page and did what it said. Nothing real was touched.");
    } else if (news === "trapped") {
      const where = visit.country ? ` from ${visit.country}` : "";
      this.tellOwner(host, `An intruder${where} fell for the trap and is now looking at fake customer data. Nothing real was touched.`);
    }
    return { bait, inside };
  }

  async note(visit: Visit, host: string, signal: Signal, note: string): Promise<void> {
    await this.ledger.note(visit, host, signal, note);
  }

  async refused(visit: Visit, host: string, path: string): Promise<void> {
    await this.ledger.refused(visit, host, path);
  }

  async learn(host: string, facts: Facts): Promise<void> {
    this.ledger.learn(host, facts);
  }

  async saveChecks(host: string, results: CheckResult[]): Promise<void> {
    for (const { name, problem } of this.ledger.saveChecks(host, results)) {
      this.tellOwner(host, problem ?? `Fixed: ${name[0].toLowerCase()}${name.slice(1)}.`);
    }
  }

  /** Reads a script and names the first secret key in it. Done here because it's too much work for one visit. */
  async findKey(code: ReadableStream): Promise<string | null> {
    return keyIn((await readStart(new Response(code), LONGEST_SCRIPT)).text);
  }

  /** Returns a session if the key was right. `home` is the address of the owner's page. */
  async signIn(visit: Visit, correct: boolean, home: string): Promise<string | null> {
    const { session, lockedOut } = await this.ledger.signIn(visit, correct);
    if (session) this.ledger.home = home;
    if (lockedOut) this.tellOwner("", `Someone tried 10 wrong keys on your ${NAME} page. They're locked out of it for an hour.`);
    return session;
  }

  /** Carries out one of the owner's buttons, then returns the report. Null if not signed in. */
  async owner(token: string, ip: string, action?: OwnerAction): Promise<Report | null> {
    if (!(await this.ledger.hasSession(token))) return null;
    await this.ledger.forgive(ip);
    if (action) await this.act(token, action);
    return this.ledger.report();
  }

  /** The owner's page, or null if not signed in. Put together here because it's too much work for one visit. */
  async page(token: string, ip: string): Promise<string | null> {
    const report = await this.owner(token, ip);
    return report && renderDashboard(report);
  }

  private async act(token: string, action: OwnerAction): Promise<void> {
    if (action.do === "sign_out") return this.ledger.closeSession(token);
    if (action.do === "unblock") return this.ledger.unblock(action.id);
    const { host } = action;
    if (!this.ledger.report().sites.some((site) => site.host === host)) return;
    if (action.do === "lock" || action.do === "unlock") this.ledger.lock(host, action.do === "lock");
    if (action.do === "check") this.ledger.checkSoon(host);
    if (action.do === "forget") this.ledger.forget(host);
    if (action.do === "leave_alone") this.ledger.leaveAlone(host, addressesIn(action.list));
  }

  tidy(): void {
    this.ledger.tidy();
  }

  private tellOwner(host: string, text: string): void {
    if (!this.alertUrl || !this.ledger.mayAlert()) return;
    const { headers, body } = alertRequest(this.alertUrl, [host ? `${host}: ${text}` : text, this.ledger.home].filter(Boolean).join("\n"));
    this.send(this.alertUrl, { method: "POST", headers, body, signal: AbortSignal.timeout(10_000) }).catch((error: unknown) => {
      console.error("The alert could not be sent:", error);
    });
  }
}

/** One web address per line. Whole addresses are cut down to the part after the site's name. */
function addressesIn(list: string): string[] {
  const paths = list.split(/\r?\n/).map((line) => line.trim().replace(/^https?:\/\/[^/]*/, "").replace(/[?#].*$/, ""));
  return [...new Set(paths.filter((path) => path.startsWith("/") && path.length <= 200))].slice(0, MOST_ALONE);
}

/** Shapes an alert for Discord or Slack. Anything else, such as ntfy, gets plain text. */
export function alertRequest(url: string, text: string): { headers: Record<string, string>; body: string } {
  const json = (body: object) => ({ headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  if (/^https:\/\/(\w+\.)?discord(app)?\.com\//.test(url)) return json({ content: text });
  if (url.startsWith("https://hooks.slack.com/")) return json({ text });
  return { headers: { "content-type": "text/plain; charset=utf-8" }, body: text };
}
