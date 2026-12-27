// The Cloudflare side: the Worker that stands in front of your sites, and one
// Durable Object that holds its memory for all of them.

import { DurableObject, type DurableObjectState } from "cloudflare:workers";
import type { Act } from "./decoys.ts";
import type { Context, Env, Store } from "./gate.ts";
import type { HomeStore } from "./home.ts";
import { Keeper, type OwnerAction } from "./keeper.ts";
import { type CheckResult, type Facts, Ledger, type Visit } from "./ledger.ts";
import type { Signal } from "./rules.ts";
import { createShield } from "./shield.ts";

const DAY = 24 * 60 * 60 * 1000;

export class ShieldStore extends DurableObject<Env> implements Store, HomeStore {
  private keeper: Keeper;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const { storage } = ctx;
    this.keeper = new Keeper(new Ledger((query, ...values) => storage.sql.exec(query, ...values).toArray()), env.SHIELD_ALERT_URL);
    void ctx.blockConcurrencyWhile(async () => {
      if ((await storage.getAlarm()) === null) await storage.setAlarm(Date.now() + DAY);
    });
  }

  /** Throws old records away once a day. Cloudflare calls this when the time set with setAlarm comes. */
  async alarm(): Promise<void> {
    // Book the next round first, so a failed one can't end them for good.
    await this.ctx.storage.setAlarm(Date.now() + DAY);
    this.keeper.tidy();
  }

  // Only methods written out here can be called from the Worker.
  site(host: string, secure: boolean) {
    return this.keeper.site(host, secure);
  }
  enter(ip: string, host: string, path: string, secure: boolean) {
    return this.keeper.enter(ip, host, path, secure);
  }
  step(visit: Visit, host: string, act: Act) {
    return this.keeper.step(visit, host, act);
  }
  note(visit: Visit, host: string, signal: Signal, note: string) {
    return this.keeper.note(visit, host, signal, note);
  }
  refused(visit: Visit, host: string, path: string) {
    return this.keeper.refused(visit, host, path);
  }
  learn(host: string, facts: Facts) {
    return this.keeper.learn(host, facts);
  }
  saveChecks(host: string, results: CheckResult[]) {
    return this.keeper.saveChecks(host, results);
  }
  findKey(code: ReadableStream) {
    return this.keeper.findKey(code);
  }
  signIn(visit: Visit, correct: boolean, home: string) {
    return this.keeper.signIn(visit, correct, home);
  }
  page(token: string, ip: string) {
    return this.keeper.page(token, ip);
  }
  owner(token: string, ip: string, action: OwnerAction) {
    return this.keeper.owner(token, ip, action);
  }
}

interface CloudflareContext extends Context {
  exports: { ShieldStore: { getByName(name: string): Store & HomeStore } };
}

export default { fetch: createShield((ctx: CloudflareContext) => ctx.exports.ShieldStore.getByName("main")) };
