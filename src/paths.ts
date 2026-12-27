// Web addresses no real visitor opens. Each one is a tripwire.

import { decode } from "./inspect.ts";

export type Kind =
  /** Secrets files. Always answered with the fake one, so a real one can never get out. */
  | "secrets"
  /** Files that must never be handed out, even if the site has them by mistake. */
  | "private"
  /** The fake admin area. It only appears where the site has nothing of its own. */
  | "admin"
  /** The fake customer service for programs. Same rule. */
  | "api"
  /** Weak spots that scanners look for. */
  | "probe"
  /** Addresses this kind of site may simply not have, such as old .php pages. */
  | "guess";

/** Where the fake admin area goes. The second is for sites that have, or may have, their own /admin. */
export const ADMIN = "/admin";
export const SPARE_ADMIN = "/internal/admin";

const KINDS: [Kind, RegExp][] = [
  ["secrets", /\/\.env(?![a-z0-9])/],
  [
    "private",
    /\/\.(?:git|svn|hg|aws|azure|ssh|docker|kube|vscode|idea|htaccess|htpasswd|ds_store|npmrc|pypirc|netrc|pgpass|my\.cnf|bash_history)(?![a-z0-9])|\/id_(?:rsa|dsa|ecdsa|ed25519)(?![a-z0-9])|^\/(?:backup|dump|database|db|site|www|mysql|data)\.(?:sql|sqlite3?|db|zip|tar|tgz|rar|7z|gz|bak)(?![a-z0-9])/,
  ],
  ["api", /^\/api\/internal(?:\/|$)/],
  [
    "probe",
    /\/(?:wp-(?:admin|login|content|includes|config)|xmlrpc\.php|phpmyadmin|phpunit)|^\/(?:pma|administrator|cgi-bin|actuator|_ignition|telescope|solr|boaform|hnap1|jenkins|manager\/html|autodiscover|owa|geoserver|struts2?|console\/login)(?:\/|$)|^\/server-(?:status|info)$|\/(?:phpinfo|info|test|shell|c99|r57|wso|alfa|adminer|eval-stdin|config|setup|install|upload)\.php$/,
  ],
  ["guess", /\.(?:php\d?|phtml|aspx?|ashx|jspx?|cgi|cfm|do)$/],
];

/** Which kind of tripwire an address is, or null for an ordinary one. `admin` is where this site's fake admin area is. */
export function kindOf(path: string, admin: string): Kind | null {
  const plain = decode(path).toLowerCase().replace(/[\\/]+/g, "/");
  if (plain === admin || plain.startsWith(`${admin}/`)) return "admin";
  return KINDS.find(([, pattern]) => pattern.test(plain))?.[0] ?? null;
}

/** True if the owner said to leave this address alone. "*" matches anything. */
export function isAlone(path: string, patterns: string[]): boolean {
  return patterns.some((pattern) => {
    const parts = pattern.split("*").map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
    return new RegExp(`^${parts.join(".*")}$`).test(path);
  });
}
