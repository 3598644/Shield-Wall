// What each suspicious act is worth, and when it adds up to a block.
// 100 points within an hour block a visitor from sending anything.

export const SIGNALS = {
  bait_used: { points: 200, label: "Used something stolen from the trap" },
  agent: { points: 100, label: "Followed a note only an AI would act on" },
  tool: { points: 60, label: "Used a known hacking tool" },
  bait_taken: { points: 50, label: "Took the fake secrets file" },
  attack: { points: 40, label: "Sent an attack" },
  probe: { points: 35, label: "Looked for a weak spot" },
  login: { points: 35, label: "Guessed at the fake login" },
  guess: { points: 20, label: "Guessed at an address" },
  /** One is noted for every ten wrong sign-ins. */
  guessing: { points: 10, label: "Guessed passwords" },
} as const;

export type Signal = keyof typeof SIGNALS;

export const HOUR = 3_600_000;
const BLOCK_AT = 100;
const BLOCK_HOURS = [1, 6, 24];

/** Adds up the last hour of one visitor's acts. */
export function score(events: { signal: Signal; at: number; times: number }[], now: number): number {
  let points = 0;
  for (const { signal, at, times } of events) {
    // Asking for the same missing address again is a broken link, not a second guess.
    if (now - at <= HOUR) points += SIGNALS[signal].points * (signal === "guess" ? 1 : times);
  }
  return points;
}

/** When a block should end, or null if the points don't earn one. Each new block lasts longer. */
export function blockUntil(points: number, earlierBlocks: number, now: number): number | null {
  if (points < BLOCK_AT) return null;
  return now + BLOCK_HOURS[Math.min(earlierBlocks, BLOCK_HOURS.length - 1)] * HOUR;
}
