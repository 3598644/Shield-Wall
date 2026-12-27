// What a refused visitor sees: a plain page for people, data for programs.
// It never mentions the shield.

const REFUSALS = {
  blocked: [403, "This request was blocked", "It looked like an attack on this site. If that's a mistake, please try again in an hour."],
  locked: [503, "Nothing can be sent right now", "This site is open for reading only at the moment. Please try again later."],
  guessed_out: [429, "Too many tries", "Please wait an hour, then try again."],
  too_fast: [429, "Too many requests", "Please wait a minute, then try again."],
  unreachable: [502, "This site can't be reached right now", "Please try again in a few minutes."],
} as const;

export type Refusal = keyof typeof REFUSALS;

export function refuse(request: Request, why: Refusal): Response {
  const [status, title, message] = REFUSALS[why];
  const forPeople = request.headers.get("accept")?.includes("text/html");
  const headers = new Headers({
    "content-type": forPeople ? "text/html; charset=utf-8" : "application/json",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-robots-tag": "noindex",
  });
  if (status === 429) headers.set("retry-after", why === "too_fast" ? "60" : "3600");
  if (status === 503) headers.set("retry-after", "600");
  if (!forPeople) return new Response(JSON.stringify({ error: why, message: `${title}. ${message}` }), { status, headers });
  headers.set("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'");
  const page = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>
:root{color-scheme:light dark}
body{font:17px/1.55 system-ui,sans-serif;max-width:32rem;margin:18vh auto;padding:0 1.5rem}
h1{font-size:1.5rem;line-height:1.25;margin:0 0 .5rem}
p{margin:0}
</style>
</head>
<body>
<h1>${title}</h1>
<p>${message}</p>
</body>
</html>`;
  return new Response(page, { status, headers });
}
