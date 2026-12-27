// Puts the two halves together: the owner's page at the Worker's own address, and
// the front door for every site it stands in front of.

import { createGate, type Context, type Env, type GateOptions, type Store } from "./gate.ts";
import { createHome, isHome, type HomeStore } from "./home.ts";

export function createShield<Ctx extends Context>(getStore: (ctx: Ctx) => Store & HomeStore, options: GateOptions = {}) {
  const gate = createGate(getStore, options);
  const home = createHome(getStore, options);
  return (request: Request, env: Env, ctx: Ctx): Promise<Response> =>
    isHome(new URL(request.url).hostname) ? home(request, env, ctx) : gate(request, env, ctx);
}
