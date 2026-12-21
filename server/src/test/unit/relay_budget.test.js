// Unit tests for lib/relay_budget.js (no database, no network).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRelayBudget, relayClassOf, RELAY_CLASSES } from '../../lib/relay_budget.js';

function clock() {
  let t = 1_000_000;
  return { now: () => t, advance: (ms) => { t += ms; } };
}

test('frame types are mapped to the right bucket', () => {
  for (const type of ['message', 'ack']) assert.equal(relayClassOf(type), 'message');
  for (const type of ['hs_hello', 'hs_response', 'hs_finish', 'hs_confirm', 'rekey_init', 'rekey_response', 'rekey_finish']) {
    assert.equal(relayClassOf(type), 'interactive');
  }
  assert.equal(relayClassOf('whatever'), 'interactive'); // unknown = strictest
});

test('a normal burst of messages passes, a flood is refused with a retry delay', () => {
  const c = clock();
  const budget = createRelayBudget({ now: c.now });
  const { capacity } = RELAY_CLASSES.message;
  for (let i = 0; i < capacity; i++) assert.equal(budget.check(1, 'message').ok, true);
  const refused = budget.check(1, 'message');
  assert.equal(refused.ok, false);
  assert.ok(refused.retryAfterS >= 1);
});

test('the bucket refills over time', () => {
  const c = clock();
  const budget = createRelayBudget({ now: c.now });
  for (let i = 0; i < RELAY_CLASSES.message.capacity; i++) budget.check(1, 'message');
  assert.equal(budget.check(1, 'message').ok, false);
  c.advance(1000);                                    // 10 tokens / s
  for (let i = 0; i < 10; i++) assert.equal(budget.check(1, 'message').ok, true);
  assert.equal(budget.check(1, 'message').ok, false);
});

test('handshake / rekey traffic is limited much more strictly than messages', () => {
  const c = clock();
  const budget = createRelayBudget({ now: c.now });
  for (let i = 0; i < RELAY_CLASSES.interactive.capacity; i++) assert.equal(budget.check(1, 'hs_hello').ok, true);
  assert.equal(budget.check(1, 'rekey_init').ok, false);   // hs_* and rekey_* share a bucket
  assert.equal(budget.check(1, 'message').ok, true);        // messages are unaffected
});

test('budgets are per user: one flooder does not slow the others', () => {
  const c = clock();
  const budget = createRelayBudget({ now: c.now });
  for (let i = 0; i < 1000; i++) budget.check(1, 'message');
  assert.equal(budget.check(1, 'message').ok, false);
  assert.equal(budget.check(2, 'message').ok, true);
});

test('reconnecting does not reset the budget (state is keyed by user, not by socket)', () => {
  const c = clock();
  const budget = createRelayBudget({ now: c.now });
  for (let i = 0; i < RELAY_CLASSES.interactive.capacity; i++) budget.check(7, 'hs_hello');
  assert.equal(budget.check(7, 'hs_hello').ok, false);
});

test('prune forgets idle users only', () => {
  const c = clock();
  const budget = createRelayBudget({ now: c.now, idleMs: 60_000 });
  budget.check(1, 'message');
  c.advance(30_000);
  budget.check(2, 'message');
  c.advance(40_000);                                   // user 1 idle 70 s, user 2 idle 40 s
  budget.prune();
  assert.equal(budget.size(), 1);
});
