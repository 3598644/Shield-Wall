// Looks at a single request: who sent it, and does it look like an attack?
// Everything here must be sure of itself, because a match gets the request refused.

/** The visitor's address. IPv6 is cut to the /64 network one home or phone gets. */
export function clientAddress(headers: Headers): string {
  const ip = headers.get("cf-connecting-ip")?.trim().toLowerCase();
  if (!ip) return "unknown";
  const v4 = ip.match(/^(?:::ffff:)?(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) return v4[1];
  const [head, tail] = ip.split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const zeros = tail === undefined ? 0 : Math.max(0, 8 - left.length - right.length);
  const groups = [...left, ...Array<string>(zeros).fill("0"), ...right];
  return `${groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, "")).join(":")}::/64`;
}

const SCRIPT_CALL = String.raw`(?:alert|confirm|prompt|eval|fetch|document|window|location|import|atob|top|self)\b`;

const ATTACKS: [string, RegExp[]][] = [
  [
    "database attack",
    [
      // ' or 1=1     " or "a"="a     ') or ('1'='1
      /['"`]\s*\)*\s*(?:or|and|\|\||&&)\s*\(*\s*(?:not\s+)?(?:\d+|'[^']{0,20}'|"[^"]{0,20}")\s*(?:=|<|>|like\b)\s*['"\d(]/i,
      // 1 or 1=1     1) and (5=5
      /\d\s*\)*\s+(?:or|and)\s+\(*(\d+)\s*=\s*\1(?!\d)/i,
      // ' or name = 'x     ' or name like '%
      /'\s*\)*\s*(?:or|and)\s+\(*[a-z_][\w.]{0,30}\s*(?:=|like)\s*['"]/i,
      // admin'--     x' or true #
      /'\s*\)*\s*;?\s*(?:(?:or|and)\s+\w{1,10}\s*)?(?:--|#|\/\*)[\s\-+]*$/i,
      /\bunion\s+(?:all\s+|distinct\s+)?select\s+(?:null\b|\d|[@('"*]|[\w.]+\s*(?:,|\(|from\s+\w))/i,
      /;\s*(?:drop|alter|truncate)\s+(?:table|database|schema)\s+[a-z_]/i,
      /\b(?:pg_)?sleep\(\s*\d+(?:\.\d+)?\s*\)|\bbenchmark\(\s*\d+\s*,|\bwaitfor\s+delay\s+['"]|\binformation_schema\.\w|\bxp_cmdshell\b|\b(?:extractvalue|updatexml|load_file)\(/i,
    ],
  ],
  [
    "script attack",
    [
      new RegExp(String.raw`<\s*script\b[^>]{0,200}>\s*\(?${SCRIPT_CALL}`, "i"),
      new RegExp(String.raw`<[a-z][^>]{0,200}[\s/"']on[a-z]{3,20}\s*=\s*["'\s]*${SCRIPT_CALL}`, "i"),
      /\bjavascript:\s*[\w$.[\]]+[(=`]/i,
    ],
  ],
  [
    "command attack",
    [
      /(?:[;|]|&&)\s*(?:cat\s+[/.~]|(?:curl|wget)\s+(?:-|https?:|\w+\.\w)|(?:ba|z|da)?sh\s*(?:$|-[ci]\b|<)|nc\s+-|(?:whoami|uname|ifconfig|ipconfig)\s*(?:$|-|[;|&])|id\s*(?:$|[;|&])|powershell\s+-|python3?\s+-c\b|perl\s+-e\b)/i,
      /\$\(\s*(?:curl|wget|cat|id|whoami|uname|bash|sh|nc|ping|sleep|ls)\b/i,
      /`\s*(?:curl|wget|cat|id|whoami|uname|bash|sh|nc|ping|sleep|ls)\b[^`]{0,80}`/i,
      /\$\{[^}]{0,40}(?:jndi|lower|upper|env|sys|java|ctx)\s*:|\$\{::-/i,
      /<\?(?:php\b|=)/i,
      /(?:\{\{|\$\{|#\{|<%=?)\s*\d+\s*[*+]\s*\d+\s*(?:\}|%>)/,
    ],
  ],
  [
    "file attack",
    [
      /(?:\.\.[\\/]+){2,}|\/etc\/(?:passwd|shadow)\b|\/proc\/self\/|\bwindows[\\/]win\.ini\b/i,
      /\b(?:php:\/\/(?:filter|input)|expect:\/\/|file:\/\/\/(?:etc|proc|c:\/windows))/i,
    ],
  ],
  ["server attack", [/\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b/i]],
  ["object attack", [/\b__proto__\b|\bconstructor(?:\]?\[|\.)prototype\b/]],
];
/** No address needs script code in it. A form might, such as a page editor. */
const ADDRESS_ONLY = /<\s*script\b|<[a-z][^>]{0,200}[\s/"']on[a-z]{3,20}\s*=/i;

/** Undoes %-codes. A broken one doesn't spoil the rest. */
export function decode(text: string): string {
  return text.replace(/(?:%[0-9a-f]{2})+/gi, (codes) => {
    try {
      return decodeURIComponent(codes);
    } catch {
      return codes.replace(/%([0-9a-f]{2})/gi, (_, code: string) => String.fromCharCode(parseInt(code, 16)));
    }
  });
}

/** Names the attack found in some text, or null if it looks ordinary. */
export function attackIn(text: string): string | null {
  // Attackers hide behind extra codes, and use /* */ where a space would give them away.
  const plain = decode(decode(text)).replace(/\/\*[^*]{0,40}\*\//g, " ");
  return ATTACKS.find(([, patterns]) => patterns.some((pattern) => pattern.test(plain)))?.[0] ?? null;
}

/** Searches a web address: the path, then the name and value of everything after the "?". */
export function attackInAddress(url: URL): string | null {
  for (const text of [url.pathname, ...[...url.searchParams].flat()]) {
    const found = attackIn(text) ?? (ADDRESS_ONLY.test(decode(text)) ? "script attack" : null);
    if (found) return found;
  }
  return null;
}

const MOST_SEARCHED = 8192;

/** Searches a small form or JSON request. The request itself can still be read afterwards. */
export async function attackInBody(request: Request): Promise<string | null> {
  const type = request.headers.get("content-type") ?? "";
  const isForm = /^application\/x-www-form-urlencoded\b/i.test(type);
  if (!request.body || !(isForm || /^application\/([\w.-]+\+)?json\b/i.test(type))) return null;
  if (Number(request.headers.get("content-length")) > MOST_SEARCHED) return null;
  const text = await readText(request.clone(), MOST_SEARCHED);
  if (!text) return null;
  const pieces: string[] = [];
  if (isForm) {
    pieces.push(...[...new URLSearchParams(text)].flat());
  } else {
    try {
      JSON.parse(text, (key, value: unknown) => {
        pieces.push(key);
        if (typeof value === "string") pieces.push(value);
        return value;
      });
    } catch {
      return null; // The site will refuse broken data itself.
    }
  }
  for (const piece of pieces) {
    const found = attackIn(piece);
    if (found) return found;
  }
  return null;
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

/** Reads a body as text, or returns null as soon as it passes `max` bytes. */
export async function readText(source: Request | Response, max: number): Promise<string | null> {
  const { text, cut } = await readStart(source, max);
  return cut ? null : text;
}

/** Reads the first `max` bytes of a body as text. `cut` is true if there was more. */
export async function readStart(source: Request | Response, max: number): Promise<{ text: string; cut: boolean }> {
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
    if (left < 0) {
      reader.cancel().catch(() => {});
      return { text, cut: true };
    }
  }
}
