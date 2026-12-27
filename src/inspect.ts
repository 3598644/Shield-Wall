// Looks at a single request: who sent it, and does it look like an attack?
// Everything here must be sure of itself, because a match gets the request refused.

/** Every program that runs on Cloudflare itself calls from this one address. */
const SHARED_ADDRESS = "2a06:98c0:3600::103";

/** The visitor's address. IPv6 is cut to the /64 network one home or phone gets. */
export function clientAddress(headers: Headers): string {
  const ip = headers.get("cf-connecting-ip")?.trim().toLowerCase();
  if (!ip) return "unknown";
  const program = ip === SHARED_ADDRESS && headers.get("cf-worker");
  if (program) return `${program} (runs on Cloudflare)`;
  const v4 = ip.match(/^(?:::ffff:)?(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) return v4[1];
  const [head, tail] = ip.split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const zeros = tail === undefined ? 0 : Math.max(0, 8 - left.length - right.length);
  const groups = [...left, ...Array<string>(zeros).fill("0"), ...right];
  return `${groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, "")).join(":")}::/64`;
}

/** Builds a pattern from named parts. Capitals and small letters count the same. */
const re = (text: TemplateStringsArray, ...parts: string[]) => new RegExp(String.raw(text, ...parts), "i");

const OR = String.raw`(?:or|and|\|\||&&)`;
/** Where a value ends early, so what follows becomes part of the site's own question to its database. */
const BREAK = String.raw`['"\x60\d]\s*\)*\s*`;
const END = String.raw`\s*(?:$|[;|&#])`;
/** What script attacks run. Counters and chat boxes in a page editor do other things. */
const CALL = String.raw`(?:(?:alert|confirm|prompt|eval|fetch|atob|import)\s*[(\x60]|(?:window|document|self|top|parent)\s*(?:\[|\.\s*(?:location|cookie)\b)|location\s*[=.(])`;

const ATTACKS: [string, RegExp[]][] = [
  [
    "database attack",
    [
      // ' or 1=1     " or "a"="a     ') or ('1'='1     ' or 1 in (1)
      re`['"\x60]\s*\)*\s*${OR}\s*\(*\s*(?:not\s+)?\(*(?:\d+|'[^']{0,20}'|"[^"]{0,20}")\)*\s*(?:(?:[=<>]|!=|like\b)\s*['"\d(]|in\s*\(|between\s+\d|is\s+(?:not\s+)?null\b)`,
      // 1 or 1=1     1) and (5=5
      re`\d\s*\)*\s+(?:or|and)\s+\(*(\d+)\s*=\s*\1(?!\d)`,
      // ' or name = 'x     ' or name like '%     Only after a quote that closes nothing, unlike in size='10' or size='12'.
      re`^[^']*(?:'[^']*'[^']*)*'\s*\)*\s*(?:or|and)\s+\(*[a-z_][\w.]{0,30}\s*(?:(?:=|like)\s*['"]|is\s+(?:not\s+)?null\b)`,
      // admin'--     x' or true #     '='
      re`'\s*\)*\s*;?\s*(?:(?:or|and)\s+\w{1,10}\s*)?(?:--|#|\/\*)[\s\-+]*$|^'\s*[-=+*^&|]+\s*'{1,2}\s*(?:or\s*')?$`,
      // 1 and ascii(     ' or 5=cast(     1 or sleep (5)
      re`${BREAK}${OR}\s*\(*\s*(?:not\s+)?(?:\d+\s*[=<>]\s*)?(?:(?:ascii|substr|substring|cast|convert|char|chr|concat|length|exists|like)\(|sleep\s*\()`,
      re`(?<![a-z])union(?:\s+(?:all|distinct))?[\s(]+(?:values\s*\(|select\s*(?:\(|null\b|\d|[@'"*]|[\w.]+(?:\(|,\w|\s*,\s*(?:null\b|\d|[\w.]+\s+from\b)|\s+from\s+\w)))`,
      // (select count(     (select 1,     ' or (select name from users)
      re`\(\s*select\s+(?:(?:count|sum|min|max|char|chr|concat|group_concat|substr|substring|ascii|cast|convert|sleep|pg_sleep)\(|\w+\(\)|\*\s*from\b|@@|case\s+when\b|null\b|\d+\s*,)`,
      re`(?:${BREAK}${OR}|\|\||[=<>+,])\s*(?:not\s+)?(?:exists\s*)?\(+\s*select\s[\w.,*\s]{1,80}\sfrom\s+[\w.]+\s*(?:\)|(?:where|limit|order|group)\b)`,
      re`;\s*(?:drop|alter|truncate)\s+(?:table|database|schema)\s+[a-z_]`,
      re`;\s*(?:select\s+[\w.,*\s]{1,80}\sfrom|delete\s+from)\s+[\w.]+\s*(?:;|--|#|where\s+\w+\s*(?:[=<>]|like\b|in\b))`,
      re`;\s*(?:update\s+[\w.]+\s+set\s+[\w.]+\s*=|insert\s+into\s+[\w.]+\s*(?:\([\w\s,.]{1,200}\)\s*)?values\s*\()`,
      re`(?:^|[-+*/,(|&'"]|\b(?:and|or|select|then|else))\s*(?:pg_)?sleep\(\s*\d+(?:\.\d+)?\s*\)`,
      re`\bbenchmark\(\s*\d+\s*,|\bwaitfor\s+delay\s+['"]|\binformation_schema\.\w|\bxp_cmdshell\b|\bdbms_(?:pipe|lock)\.\w`,
      re`\b(?:extractvalue|updatexml|load_file|pg_read_file|randomblob)\(|\binto\s+(?:out|dump)file\b`,
      // password[$ne]     $where     Other names keep their [$gt]: some sites filter lists that way.
      re`\b(?:user(?:name)?|login|e?mail|pass(?:word|wd)?|pwd|token|otp|key)\]?\[\$\w+\]|^\$where$`,
    ],
  ],
  [
    "script attack",
    [
      re`<\s*script\b[^>]{0,200}>\s*\(?${CALL}`,
      re`<[a-z][^]{0,200}[\s/"']on(?!click|change|input|submit)[a-z]{3,20}\s*=\s*["'\s]*${CALL}`,
      re`\bjavascript:\s*(?!void\b|(?:window\.)?(?:print|close|history)\b)[\w$.[\]]+[(=\x60]`,
      // Sends a visitor's cookies away.
      re`['"\x60]\s*\+\s*(?:\w{1,30}\(\s*)?document\s*\.\s*cookie`,
      re`\bconstructor\s*\.\s*constructor\s*\(`,
    ],
  ],
  [
    "command attack",
    [
      re`(?:[;|]|&&)\s*(?:cat\s+[/.~][\w./*?-]|(?:curl|wget)\s+(?:-|https?:|\w+\.\w)|(?:ba|z|da)?sh\s*(?:$|-[ci]\b|<)|nc\s+(?:-|\d+\.)|ls\s+[-/]|rm\s+-|ping\s+-|sleep\s+\d+${END}|(?:whoami|uname|ifconfig|ipconfig)\s*(?:$|[-;|&#])|powershell\s+-|python3?\s+-c\b|perl\s+-e\b)`,
      // A bare "id" is a common word in lists, so this looks at what comes before it.
      re`(?:^|[\d"'./=)&|])\s*[;|&]\s*(?:id|env|ls|pwd)\s*(?:$|[;&#])`,
      re`\$\(\s*(?:curl|wget|cat|id|whoami|uname|bash|sh|nc|ping|sleep|ls)\b`,
      // Only if there's nothing else in it: people who write about code put commands between these quotes too.
      re`^[^\s\x60]{0,80}\x60\s*(?:curl|wget|cat|id|whoami|uname|bash|sh|nc|ping|sleep|ls)\b[^\x60]{0,80}\x60[^\s\x60]{0,80}$`,
      re`\$\{[^{}]{0,40}(?:jndi|lower|upper|env|sys|java|ctx)\s*:|\$\{::-`,
      re`<\?(?:php\b|=)`,
      re`(?:\{\{|\$\{|#\{|<%=?)\s*\d+\s*[*+]\s*\d+\s*(?:\}|%>)`,
      re`\{\{[^{}]{0,200}(?:__(?:class|globals|mro|subclasses|builtins|import|init)__|\bconfig\.items\()|\{%-?\s*import\s+os\b`,
      re`\(\)\s*\{\s*:;\s*\}\s*;|\bjava\.lang\.(?:Runtime|ProcessBuilder)\b|\bgetRuntime\(\)`,
    ],
  ],
  [
    "file attack",
    [
      // ../../x as the start of a value. Inside a longer text it's more likely a link.
      re`^[\w:/\\.-]{0,200}(?<!\.)(?:\.{2,}[\\/]+){2,}|\.\.[\\/]+\.env\b`,
      re`^\S{0,200}(?:\/etc\/[./]{0,10}(?:passwd|shadow)\b|\/proc\/self\/)|\bwindows[\\/]win\.ini\b`,
      re`\b(?:php:\/\/(?:filter|input)|expect:\/\/|file:\/\/\/(?:etc|proc|c:\/windows)|(?:gopher|dict):\/\/(?:127\.|localhost|0\.0\.0\.0|\[::))`,
      re`<!entity\s+%?\s*\w+\s+(?:system|public)\b`,
    ],
  ],
  // The inside address where cloud servers keep their keys, in a few spellings.
  ["server attack", [re`\b169\.254\.169\.254\b|\b100\.100\.100\.200\b|\/\/(?:2852039166|0xa9fea9fe)\b|\bmetadata\.google\.internal\b`]],
  ["object attack", [/^[\w.[\]'"]{0,80}(?:\b__proto__\b|\bconstructor(?:\]?\[|\.)prototype\b)/]],
];
/** No address needs script code in it. A form might, such as a page editor. */
const ADDRESS_ONLY = /<\s*script\b|<[a-z][^]{0,200}[\s/"']on[a-z]{3,20}\s*=/i;

/** Undoes %-codes, even if they were put on several times. */
export function decode(text: string): string {
  let plain = text;
  for (let i = 0; i < 4 && /%[0-9a-f]{2}/i.test(plain); i++) plain = decodeOnce(plain);
  return plain;
}

/** A broken code doesn't spoil the rest. */
function decodeOnce(text: string): string {
  return text.replace(/(?:%[0-9a-f]{2})+/gi, (codes) => {
    try {
      return decodeURIComponent(codes);
    } catch {
      return codes.replace(/%([0-9a-f]{2})/gi, (_, code: string) => String.fromCharCode(parseInt(code, 16)));
    }
  });
}

/** Strips what attackers hide behind: extra codes, look-alike letters, and notes used as spaces. */
function plain(text: string): string {
  return decode(text)
    .normalize("NFKC")
    .replace(/\/\*!\d{0,6}([^*]{0,100})\*\//g, " $1 ")
    .replace(/\/\*[^*]{0,100}\*\/|(?:--|#)[^\n]{0,100}\n/g, " ");
}

/** Every attack has one of these in it. Most values in a big request don't, and skipping those keeps it quick. */
const WORTH_SEARCHING = new RegExp(
  [
    String.raw`[^\w\s.,:@+\-/!?)\]}]`,
    String.raw`\.\./|/(?:etc|proc)/|(?:php|expect|file|gopher|dict)://|//(?:2852039166|0xa9fea9fe)`,
    String.raw`union|schema|cmdshell|dbms_|(?:out|dump)file|169\.254|100\.100|\.internal|java\.lang|__proto__|constructor`,
  ].join("|"),
  "i",
);

/** Names the attack found in some text, or null if it looks ordinary. */
export function attackIn(text: string): string | null {
  if (!WORTH_SEARCHING.test(text)) return null;
  const shown = plain(text);
  return ATTACKS.find(([, patterns]) => patterns.some((pattern) => pattern.test(shown)))?.[0] ?? null;
}

/** Searches a web address: the path, then the name and value of everything after the "?". */
export function attackInAddress(url: URL): string | null {
  for (const text of [url.pathname, ...[...url.searchParams].flat()]) {
    const found = attackIn(text) ?? (ADDRESS_ONLY.test(plain(text)) ? "script attack" : null);
    if (found) return found;
  }
  return null;
}

/** For programs that write every visit into a log, or show it on an admin page. */
const HEADER_ATTACKS: [string, RegExp][] = [
  ["command attack", /\$\{[^{}]{0,40}(?:jndi|lower|upper|env|sys|java|ctx)\s*:|\$\{::-|\(\)\s*\{\s*:;/i],
  ["script attack", ADDRESS_ONLY],
];

/** These only mean something inside a server. From outside, they're an attempt to skip its sign-in. */
const INSIDE_ONLY = ["x-original-url", "x-rewrite-url", "x-middleware-subrequest"];

/** Kept narrow, because a mistake here would lock someone out of every page. That's also why cookies are skipped. */
export function attackInHeaders(headers: Headers): string | null {
  if (INSIDE_ONLY.some((name) => headers.has(name)) && headers.get("user-agent") !== "Next.js Middleware") return "sign-in bypass";
  const text = [...headers].map(([name, value]) => (name === "cookie" ? "" : value)).join("\n");
  return HEADER_ATTACKS.find(([, pattern]) => pattern.test(text))?.[0] ?? null;
}

const MOST_SEARCHED = 65_536;
const FORM = /^\s*(?:application\/x-www-form-urlencoded|multipart\/form-data)\b/i;
const DATA = /^\s*(?:application|text)\/(?:(?:[\w.-]+\+)?(?:json|xml)|plain)\b/i;
const LIKE_JSON = /^\s*(?:$|[{["])/;
/** Alphabets that hide what a text says. No browser sends these, but some sites read them. */
const ODD_ALPHABET = /charset\s*=\s*["']?\s*(?:utf-?(?:7|16|32)|ucs-?[24]|ibm|cp-?(?:037|273|500|1026|1047)|(?:x-)?ebcdic)/i;

/** Searches a form or other data, unless there's a lot of it. The request itself can still be read afterwards. */
export async function attackInBody(request: Request): Promise<string | null> {
  if (!request.body || Number(request.headers.get("content-length")) > MOST_SEARCHED) return null;
  const type = request.headers.get("content-type") ?? "";
  const isText = FORM.test(type) || DATA.test(type);
  if (isText && ODD_ALPHABET.test(type)) return "hidden attack";
  const copy = request.clone();
  let data: string | null;
  try {
    // Many sites read whatever they get as JSON, even if it claims to be a picture.
    data = await readText(unpack(copy), MOST_SEARCHED, isText ? undefined : LIKE_JSON);
  } catch {
    // A site that's less strict might still manage to unpack it.
    copy.body?.cancel().catch(() => {});
    return isText ? "hidden attack" : null;
  }
  if (!data) return null;
  for (const text of await textsIn(data, type)) {
    const found = attackIn(text);
    if (found) return found;
  }
  return null;
}

/** Undoes the packing some programs use to save space. Throws if it's a kind this can't undo. */
function unpack(source: Request): Request | Response {
  const packing = source.headers.get("content-encoding")?.trim().toLowerCase().replace("x-gzip", "gzip") || "identity";
  if (packing === "identity" || !source.body) return source;
  return new Response(source.body.pipeThrough(new DecompressionStream(packing as CompressionFormat)));
}

/** Every text in the data, read in each way a site might read it. */
async function textsIn(data: string, type: string): Promise<Set<string>> {
  const texts = new Set<string>();
  const isForm = FORM.test(type);
  try {
    JSON.parse(data);
    addJsonTexts(data, texts);
  } catch {
    // Not JSON.
  }
  try {
    const fields = isForm ? await new Response(data, { headers: { "content-type": type } }).formData() : [];
    for (const piece of [...fields].flat()) if (typeof piece === "string") texts.add(piece);
  } catch {
    // Not a proper form.
  }
  // Plain text, or so broken that only a careless site would read it. Files are left alone.
  if (texts.size === 0 && (isForm || !/[\0\uFFFD]/.test(data))) {
    for (const text of [data, ...(isForm ? data.split(/\r?\n/) : [data.replaceAll("+", " ")])]) texts.add(text);
  }
  return texts;
}

/**
 * Takes the texts straight from the letters. Going through the finished data would miss a name that's in
 * there twice, and could be made to fail with thousands of brackets.
 */
function addJsonTexts(json: string, texts: Set<string>): void {
  const parents: string[] = [];
  let name = "";
  for (const [part, written, isName] of json.matchAll(/"([^"\\]*(?:\\.[^"\\]*)*)"(\s*:)?|[{}]/g)) {
    if (part === "{") parents.push(name);
    else if (part === "}") parents.pop();
    else {
      const text = written.includes("\\") ? (JSON.parse(`"${written}"`) as string) : written;
      texts.add(text);
      if (!isName) continue;
      name = text;
      // {"password":{"$ne":""}} is written like the form field password[$ne].
      if (name.startsWith("$")) texts.add(`${parents.at(-1)}[${name}]`);
    }
  }
}

const TOOLS =
  /\b(?:sqlmap|nikto|nuclei|masscan|zgrab|nmap|wpscan|joomscan|dirbuster|dirsearch|gobuster|feroxbuster|ffuf|wfuzz|acunetix|nessus|openvas|burp ?suite|burpcollaborator|hydra|metasploit|commix|xsser|arachni|w3af|whatweb|jaeles|havij)\b/i;

export function isHackingTool(userAgent: string): boolean {
  return TOOLS.test(userAgent);
}

export function visitorKind(userAgent: string, isAgent: boolean): "AI agent" | "Hacking tool" | "Browser" | "Script" {
  if (isAgent) return "AI agent";
  if (isHackingTool(userAgent)) return "Hacking tool";
  return /^mozilla\//i.test(userAgent) && !/bot|crawl|spider|headless/i.test(userAgent) ? "Browser" : "Script";
}

/** Reads a body as text, or returns null as soon as it passes `max` bytes or doesn't start as `wanted`. */
export async function readText(source: Request | Response, max: number, wanted?: RegExp): Promise<string | null> {
  const { text, cut } = await readStart(source, max, wanted);
  return cut ? null : text;
}

/** Reads the first `max` bytes of a body as text. `cut` is true if there was more. */
export async function readStart(source: Request | Response, max: number, wanted?: RegExp): Promise<{ text: string; cut: boolean }> {
  if (!source.body) return { text: "", cut: false };
  const reader = source.body.getReader();
  const decoder = new TextDecoder();
  let left = max;
  let text = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return { text: text + decoder.decode(), cut: false };
    text += decoder.decode(value.subarray(0, left), { stream: true });
    left -= value.byteLength;
    if (left < 0 || wanted?.test(text) === false) {
      reader.cancel().catch(() => {});
      return { text, cut: true };
    }
  }
}
