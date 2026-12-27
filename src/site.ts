// The real site behind the shield: asks it things, and works out from its answers
// whether an address is in use. A decoy only ever appears where the site has nothing.

import { readStart } from "./inspect.ts";
import { sha256, type Facts } from "./ledger.ts";
import { ADMIN, SPARE_ADMIN } from "./paths.ts";

/** Sends a request to the real site. */
export type Ask = (request: Request) => Promise<Response>;

const MOST_COMPARED = 65_536;

/** An address no site has. */
export const madeUpPath = () => `/${crypto.randomUUID().replaceAll("-", "").slice(0, 20)}`;

/** Finds out what a site says about addresses it doesn't have, and whether it has its own /admin. Null if it's down. */
export async function learn(origin: string, ask: Ask): Promise<Facts | null> {
  const look = async (path: string) => {
    const request = new Request(origin + path, { redirect: "manual" });
    const answer = await finalAnswer(await ask(request), request, ask);
    return answer.status >= 500 ? undefined : fingerprint(answer, path);
  };
  const [blank, admin] = await Promise.all([look(madeUpPath()), look(ADMIN)]);
  if (blank === undefined || admin === undefined) return null;
  return { admin: admin === null ? ADMIN : SPARE_ADMIN, blank };
}

/** True if the site's answer means it has nothing at this address. The answer can still be used afterwards. */
export async function isAbsent(answer: Response, request: Request, blank: string | null, ask: Ask): Promise<boolean> {
  if (answer.status >= 500 && answer.status !== 501) return false;
  if (request.method !== "GET" && (answer.status === 405 || answer.status === 501)) return true;
  const last = await finalAnswer(answer, request, ask);
  if (isNotFound(last)) return true;
  // Comparing means reading, and a live feed never ends.
  if (blank === null || /^text\/event-stream\b/i.test(last.headers.get("content-type") ?? "")) return false;
  return (await fingerprint(last, new URL(request.url).pathname)) === blank;
}

const isNotFound = ({ status }: Response) => status === 404 || status === 410;

/** Some sites first send every address to the same one with a "/" added. What counts is what they say there. */
async function finalAnswer(answer: Response, request: Request, ask: Ask): Promise<Response> {
  const target = answer.headers.get("location");
  if (answer.status < 300 || answer.status > 399 || !target) return answer;
  const url = new URL(request.url);
  url.pathname += "/";
  return new URL(target, request.url).pathname === url.pathname ? ask(new Request(url, { redirect: "manual" })) : answer;
}

/**
 * Boils an answer down to a short code, leaving out whatever differs from one visit
 * to the next. Null means a plain "not found".
 */
async function fingerprint(answer: Response, path: string): Promise<string | null> {
  if (isNotFound(answer)) return null;
  const text = answer.headers.get("location") ?? (await readStart(answer.clone(), MOST_COMPARED)).text;
  const steady = text
    .replaceAll(encodeURIComponent(path), "")
    .replaceAll(path, "")
    .replace(/[\w+/=-]{16,}|\d+/g, "");
  return (await sha256(`${answer.status} ${answer.headers.get("content-type")} ${steady}`)).slice(0, 16);
}

/** Adds the safety headers a page lacks. Everything else goes through untouched. */
export function protect(answer: Response, secure: boolean): Response {
  if (!/^text\/html\b/i.test(answer.headers.get("content-type") ?? "")) return answer;
  const safer = new Response(answer.body, answer);
  const add = (name: string, value: string) => {
    if (!safer.headers.has(name)) safer.headers.set(name, value);
  };
  if (secure) add("strict-transport-security", "max-age=31536000");
  add("x-content-type-options", "nosniff");
  return safer;
}

/** Adds the decoys to robots.txt. Honest robots then stay out, and dishonest ones learn where to look. */
export async function robots(answer: Response, admin: string): Promise<Response> {
  if (answer.status === 304 || answer.status >= 500) return answer;
  const isText = answer.ok && /^text\/plain\b/i.test(answer.headers.get("content-type") ?? "");
  const own = isText ? (await answer.text()).trimEnd() : "";
  const text = `${own && `${own}\n\n`}User-agent: *\nDisallow: ${admin}\nDisallow: /api/internal/\n`;
  return new Response(text, { headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "max-age=3600" } });
}
