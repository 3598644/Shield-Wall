import assert from "node:assert/strict";
import { test } from "node:test";
import { blockUntil, HOUR, score, type Signal } from "../src/rules.ts";

const NOW = 1_800_000_000_000;
const seen = (signal: Signal, times = 1, ago = 0) => ({ signal, times, at: NOW - ago });

test("three attacks in an hour earn a block, two don't", () => {
  assert.equal(blockUntil(score([seen("attack", 2)], NOW), 0, NOW), null);
  assert.equal(blockUntil(score([seen("attack", 3)], NOW), 0, NOW), NOW + HOUR);
});

test("using something stolen earns a block at once", () => {
  assert.notEqual(blockUntil(score([seen("bait_used")], NOW), 0, NOW), null);
});

test("old news doesn't count", () => {
  assert.equal(score([seen("attack", 3, HOUR + 1)], NOW), 0);
});

test("the same missing address over and over counts once, so a broken link can't block anyone", () => {
  assert.equal(score([seen("guess", 500)], NOW), score([seen("guess")], NOW));
  assert.notEqual(blockUntil(score(Array.from({ length: 5 }, () => seen("guess")), NOW), 0, NOW), null);
});

test("a hundred wrong sign-ins in an hour earn a block", () => {
  // One note is saved for every ten.
  assert.equal(blockUntil(score([seen("guessing", 9)], NOW), 0, NOW), null);
  assert.notEqual(blockUntil(score([seen("guessing", 10)], NOW), 0, NOW), null);
});

test("each new block lasts longer", () => {
  assert.deepEqual([0, 1, 2, 9].map((n) => (blockUntil(100, n, NOW)! - NOW) / HOUR), [1, 6, 24, 24]);
});
