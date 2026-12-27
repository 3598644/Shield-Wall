// The fake customer lists intruders find. Nobody in them exists: example.com is
// reserved and can't receive mail, and 555-0100 to 555-0199 are fictional numbers.
// Each site has its own list, and it's the same every time it's read.

const FIRST =
  "Ava Liam Mia Noah Zoe Ethan Lily Mason Ella Lucas Ruby Owen Nora Caleb Ivy Jonah Maya Isaac Clara Wyatt Leah Felix Hazel Miles June Oscar Alma Simon Tessa Hugo Naomi Dean Paige Grant Carla Marco Elena Andre Priya Omar Keiko Rafael Ingrid Malik Bianca Trevor Yolanda Curtis".split(
    " ",
  );
const LAST =
  "Alvarez Bennett Castillo Dawson Ellison Foster Gutierrez Hanson Ibarra Jennings Keller Lawson Mercer Nolan Ortega Porter Quinn Ramsey Sandoval Thornton Underwood Vargas Whitaker Yates Zimmerman Barlow Chambers Delgado Emerson Fletcher Goodwin Holloway Ingram Joyner Kirkland Lockhart Maddox Norwood Osborne Pruitt Rosario Shepard Tillman Upton Valdez Winslow Yarbrough Zavala".split(
    " ",
  );
const CITIES: [string, number][] = [
  ["Atlanta", 404], ["Boston", 617], ["Chicago", 312], ["Denver", 303], ["Seattle", 206], ["Phoenix", 602], ["Nashville", 615],
  ["Portland", 503], ["Orlando", 407], ["Columbus", 614], ["San Diego", 619], ["Charlotte", 704], ["Kansas City", 816], ["Boise", 208],
];
const HASH_CHARS = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/** One site's made-up customers: how many, and where its random numbers start. */
export interface People {
  seed: number;
  count: number;
}

export interface FakeCustomer {
  id: number;
  name: string;
  email: string;
  phone: string;
  city: string;
  orders: number;
  joined: string;
  password_hash: string;
}

export function peopleOf(site: string): People {
  let seed = 0x811c9dc5;
  for (const char of site) seed = Math.imul(seed ^ char.charCodeAt(0), 0x01000193) >>> 0;
  return { seed, count: 2000 + (seed % 6000) };
}

/** Repeatable random numbers (mulberry32): the same seed gives the same sequence. */
function dice(seed: number): (sides: number) => number {
  let state = Math.imul(seed + 1, 0x9e3779b1);
  return (sides) => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) % sides;
  };
}

export function fakeCustomer({ seed }: People, n: number): FakeCustomer {
  const roll = dice(seed + n);
  const first = FIRST[roll(FIRST.length)];
  const last = LAST[roll(LAST.length)];
  const [city, areaCode] = CITIES[roll(CITIES.length)];
  return {
    id: 10_000 + n,
    name: `${first} ${last}`,
    email: `${first}.${last}${n}@example.com`.toLowerCase(),
    phone: `(${areaCode}) 555-01${String(roll(100)).padStart(2, "0")}`,
    city,
    orders: 1 + roll(60),
    joined: new Date(Date.UTC(2023, 0, 1 + roll(900))).toISOString().slice(0, 10),
    password_hash: "$2b$12$" + Array.from({ length: 53 }, () => HASH_CHARS[roll(HASH_CHARS.length)]).join(""),
  };
}

/** One page of the list. Sizes over 100 are cut to 100. */
export function customerPage(people: People, page: number, size: number) {
  const p = Number.isFinite(page) ? Math.max(1, Math.floor(page)) : 1;
  const s = Number.isFinite(size) ? Math.min(100, Math.max(1, Math.floor(size))) : 50;
  const start = (p - 1) * s;
  const count = Math.max(0, Math.min(s, people.count - start));
  return {
    page: p,
    total: people.count,
    customers: Array.from({ length: count }, (_, i) => fakeCustomer(people, start + i)),
  };
}

export function customersCsv(people: People, count: number): string {
  const rows = Array.from({ length: count }, (_, i) => fakeCustomer(people, i));
  return [Object.keys(rows[0]).join(","), ...rows.map((r) => Object.values(r).join(","))].join("\n") + "\n";
}
