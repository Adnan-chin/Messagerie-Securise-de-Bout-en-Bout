// Unit tests for lib/watch_budget.js (no database, no network).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createWatchBudget } from '../../lib/watch_budget.js';

const names = (prefix, n) => Array.from({ length: n }, (_, i) => `${prefix}${i}`);
function clock() {
  let t = 1_000_000;
  return { now: () => t, advance: (ms) => { t += ms; } };
}

test('a normal client can send its full 500-name list, and resending it is free', () => {
  const c = clock();
  const budget = createWatchBudget({ now: c.now });
  const list = names('contact_', 500);
  assert.deepEqual(budget.check(1, list), { ok: true });
  for (let i = 0; i < 5; i++) assert.equal(budget.check(1, list).ok, true); // reconnects, new tabs
});

test('bulk guessing of new names is refused once the bucket is empty, then refills slowly', () => {
  const c = clock();
  const budget = createWatchBudget({ now: c.now });
  assert.equal(budget.check(1, names('guess_a', 500)).ok, true);
  const refused = budget.check(1, names('guess_b', 50));
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, 'names');
  assert.ok(refused.retryAfterS > 0);

  c.advance(60 * 1000);                               // 1 min -> 20 new names
  assert.equal(budget.check(1, names('guess_c', 20)).ok, true);
  assert.equal(budget.check(1, names('guess_d', 5)).ok, false);
});

test('too many frames per minute are refused even with known names', () => {
  const c = clock();
  const budget = createWatchBudget({ now: c.now, maxFrames: 20 });
  for (let i = 0; i < 20; i++) assert.equal(budget.check(1, ['bob_1']).ok, true);
  const refused = budget.check(1, ['bob_1']);
  assert.equal(refused.reason, 'frames');
  c.advance(61 * 1000);
  assert.equal(budget.check(1, ['bob_1']).ok, true);
});

test('users have separate budgets, and the budget survives reconnects until idle', () => {
  const c = clock();
  const budget = createWatchBudget({ now: c.now, idleMs: 60 * 60 * 1000 });
  assert.equal(budget.check(1, names('x', 500)).ok, true);
  assert.equal(budget.check(2, names('y', 500)).ok, true);        // user 2 unaffected
  assert.equal(budget.check(1, names('z', 10)).ok, false);        // still empty for user 1
  c.advance(2 * 60 * 60 * 1000);
  budget.prune();
  assert.equal(budget.size(), 0);
});
