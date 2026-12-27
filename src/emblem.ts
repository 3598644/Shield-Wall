// Draws each site's round shield. The paint and pattern come from the site's name,
// so a site always carries the same one.

import { peopleOf } from "./fakes.ts";

const PAINTS = ["#b8402f", "#2f6690", "#e0a92e", "#2f7f6b", "#27302e"];
const BONE = "#efe8d6";
/** How many painted pieces, and how far their edges curl. Zero pieces means a cross. */
const PATTERNS: [pieces: number, curl: number][] = [[2, 0], [4, 0], [8, 0], [6, 48], [4, 62], [0, 0]];

type Mark = "trouble" | "locked" | null;

const point = (radius: number, degrees: number) => {
  const angle = (degrees * Math.PI) / 180;
  return `${(50 + radius * Math.cos(angle)).toFixed(1)} ${(50 + radius * Math.sin(angle)).toFixed(1)}`;
};

function face(pieces: number, curl: number, paint: string): string {
  if (pieces === 0) return `<path fill="${paint}" d="M41 6h18v88h-18zM6 41h88v18h-88z"/>`;
  const step = 360 / pieces;
  const painted = Array.from({ length: pieces / 2 }, (_, i) => {
    const from = i * 2 * step - 90;
    const to = from + step;
    return `M50 50Q${point(26, from + curl)} ${point(45, from)}A45 45 0 0 1 ${point(45, to)}Q${point(26, to + curl)} 50 50z`;
  });
  return `<path fill="${paint}" d="${painted.join("")}"/>`;
}

export function shieldOf(site: string, mark: Mark = null): string {
  const { seed } = peopleOf(site);
  const paint = PAINTS[seed % PAINTS.length];
  const [pieces, curl] = PATTERNS[Math.floor(seed / 7) % PATTERNS.length];
  const rivets = Array.from({ length: 8 }, (_, i) => `M${point(46, i * 45 + 22.5)}h.01`).join("");
  const badge =
    mark === "trouble"
      ? '<circle cx="80" cy="20" r="17" fill="#b3261e" stroke="#fff" stroke-width="4"/><path d="M80 11v11m0 6.5v.01" stroke="#fff" stroke-width="5" stroke-linecap="round"/>'
      : mark === "locked"
        ? '<circle cx="80" cy="20" r="17" fill="#1c2422" stroke="#fff" stroke-width="4"/><path d="M76 19v-3.500a4 4 0 0 1 8 0v3.5" fill="none" stroke="#fff" stroke-width="2.6"/><rect x="73" y="18.5" width="14" height="10.5" rx="2" fill="#fff"/>'
        : "";
  return `<svg class="shield" viewBox="0 0 100 100" aria-hidden="true"><circle cx="50" cy="50" r="46" fill="${BONE}"/>${face(pieces, curl, paint)}<path d="M28 9v82M50 4v92M72 9v82" stroke="#000" stroke-opacity=".16"/><circle cx="50" cy="50" r="46" fill="none" stroke="#87939a" stroke-width="7"/><circle cx="50" cy="50" r="42" fill="none" stroke="#1c2422" stroke-opacity=".55" stroke-width="1.5"/><path d="${rivets}" stroke="#3b464b" stroke-width="3" stroke-linecap="round"/><circle cx="50" cy="50" r="13" fill="#6d7a81" stroke="#1c2422" stroke-opacity=".55" stroke-width="1.5"/><circle cx="46.5" cy="46" r="5.5" fill="#b4bfc4"/>${badge}</svg>`;
}

/** Four rings, filled from the rim to the middle: how deep an intruder got. The text beside it says the same. */
export function rings(depth: number): string {
  const circles = [14, 9.6, 5.2, 1.4].map((r, i) => `<circle cx="16" cy="16" r="${r}"${i < depth ? ' class="hit"' : ""}/>`);
  return `<svg class="rings" viewBox="0 0 32 32" aria-hidden="true">${circles.join("")}</svg>`;
}
