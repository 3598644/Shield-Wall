// The owner's page, at the Worker's own workers.dev address. Nothing on the
// protected sites points here.

import { renderDashboard, renderDown, renderNoKey, renderSignIn } from "./dashboard.ts";
import { type Context, type Env, visitOf } from "./gate.ts";
import { readText } from "./inspect.ts";
import type { OwnerAction } from "./keeper.ts";
import type { Report, Visit } from "./ledger.ts";
import type { Ask } from "./site.ts";

/** What the owner's page needs from the shield's memory. */
export interface HomeStore {
  signIn(visit: Visit, correct: boolean, home: string): Promise<string | null>;
  owner(token: string, ip: string, action?: OwnerAction): Promise<Report | null>;
}

const SHORTEST_KEY = 16;
const SESSION_LENGTH = 30 * 24 * 60 * 60;

export const isHome = (hostname: string) => /(?:^|\.)workers\.dev\.?$|^(?:localhost|127\.0\.0\.1|\[::1\])$/.test(hostname);

export function createHome<Ctx extends Context>(
  getStore: (ctx: Ctx) => HomeStore,
  { ask = (request) => fetch(request) }: { ask?: Ask } = {},
) {
  async function handle(request: Request, env: Env, ctx: Ctx): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname !== "/") return page("<!doctype html><title>Not found</title>Not found", 404);
    const key = env.SHIELD_KEY ?? "";
    if (key.length < SHORTEST_KEY) return page(renderNoKey(SHORTEST_KEY));

    const store = getStore(ctx);
    const visit = visitOf(request);
    const token = request.headers.get("cookie")?.match(/(?:^|;\s*)__Host-shield=([0-9a-f]{64})(?:;|$)/)?.[1] ?? "";
    if (request.method !== "POST") {
      const report = token ? await store.owner(token, visit.ip) : null;
      return page(report ? renderDashboard(report) : renderSignIn(false));
    }

    if (request.headers.get("origin") !== url.origin) return page("<!doctype html><title>Refused</title>Refused", 403);
    const form = new URLSearchParams((await readText(request, 16_384)) ?? "");
    if (form.get("do") === "sign_in") {
      const session = await store.signIn(visit, await sameSecret(form.get("key") ?? "", key), url.origin);
      return session ? backToPage(session) : page(renderSignIn(true), 401);
    }
    const action = actionIn(form);
    const report = action && token ? await store.owner(token, visit.ip, action) : null;
    if (action?.do === "check" && report?.sites.some((site) => site.host === action.host)) {
      // The check runs where the site's own visits come in, so this pays it one.
      ctx.waitUntil(ask(new Request(`https://${action.host}/robots.txt`)).catch(() => {}));
    }
    return action?.do === "sign_out" ? backToPage("") : backToPage();
  }

  return async function home(request: Request, env: Env, ctx: Ctx): Promise<Response> {
    try {
      return await handle(request, env, ctx);
    } catch (error) {
      console.error("The owner's page failed:", error);
      return page(renderDown(), 503);
    }
  };
}

function actionIn(form: URLSearchParams): OwnerAction | null {
  const name = form.get("do");
  const host = form.get("host") ?? "";
  if (name === "sign_out") return { do: name };
  if (name === "unblock") return { do: name, id: form.get("id") ?? "" };
  if (name === "leave_alone") return { do: name, host, list: form.get("list") ?? "" };
  if (name === "lock" || name === "unlock" || name === "check" || name === "forget") return { do: name, host };
  return null;
}

/** Compares two secrets without giving away, through timing, how close a guess was. */
async function sameSecret(a: string, b: string): Promise<boolean> {
  const salt = crypto.randomUUID();
  const digest = async (text: string) =>
    new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(salt + text))).join();
  return (await digest(a)) === (await digest(b));
}

/** Back to the page after a button press. Pass a session to start one, or "" to end it. */
function backToPage(session?: string): Response {
  const headers = new Headers({ location: "/", "cache-control": "no-store" });
  if (session !== undefined) {
    // Lax, so a link in an alert opens the page signed in. Buttons also check where they were pressed.
    headers.set("set-cookie", `__Host-shield=${session}; Path=/; Max-Age=${session ? SESSION_LENGTH : 0}; HttpOnly; Secure; SameSite=Lax`);
  }
  return new Response(null, { status: 303, headers });
}

function page(html: string, status = 200): Response {
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "content-security-policy":
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
      "cache-control": "no-store",
      "x-robots-tag": "noindex",
      "x-content-type-options": "nosniff",
      "referrer-policy": "same-origin",
      "strict-transport-security": "max-age=31536000",
    },
  });
}
