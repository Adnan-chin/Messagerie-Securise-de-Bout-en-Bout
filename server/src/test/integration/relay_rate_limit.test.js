// test/integration/relay_rate_limit.test.js
// -----------------------------------------------------------------------------
// Generic rate limit of relayed frames (lib/relay_budget.js) with real sockets.
// setup.js sets RATE_LIMIT_OFF=1 for the other tests; here the gateway gets its
// own tiny budget, which is always enforced. No database needed.
// -----------------------------------------------------------------------------
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { startServer, openSocket } from '../helpers.js';
import { createRelayBudget } from '../../lib/relay_budget.js';
import { issue_pq_jwt } from '../../middleware/jwt.js';
import pool from '../../db/db.js';

const ORIGIN = 'http://localhost:5173';
const b64 = (n) => crypto.randomBytes(n).toString('base64');
function sidB64() {
  const b = crypto.randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  return b.toString('base64');
}
const chatFrame = (to, sid, counter) => ({
  type: 'message', to, sid, epoch: 0, counter, nonce: b64(24), ct: b64(32),
});

let srv;
before(async () => {
  const relayBudget = createRelayBudget({
    classes: {
      interactive: { capacity: 2, refillPerSec: 0.001 },
      message: { capacity: 5, refillPerSec: 0.001 },   // no refill during the test
    },
  });
  srv = await startServer({ allowedOrigins: [ORIGIN], relayBudget });
});
after(async () => { await srv.close(); await pool.end(); });

test('a flood of messages is cut after the budget: RATE_LIMITED, nothing relayed, socket kept open', async () => {
  const alice = openSocket(srv.wsUrl, issue_pq_jwt(9101, 'alice_rl'), { origin: ORIGIN });
  const bob = openSocket(srv.wsUrl, issue_pq_jwt(9102, 'bob_rl'), { origin: ORIGIN });
  await alice.opened; await bob.opened;
  alice.send({ type: 'watch', users: ['bob_rl'] });
  await alice.next((f) => f.type === 'presence' && f.user === 'bob_rl');
  const sid = sidB64();
  try {
    for (let i = 0; i < 5; i++) alice.send(chatFrame('bob_rl', sid, i));
    for (let i = 0; i < 5; i++) await bob.next((f) => f.type === 'message' && f.counter === i);

    alice.send(chatFrame('bob_rl', sid, 5));
    const err = await alice.next((f) => f.type === 'error');
    assert.equal(err.code, 'RATE_LIMITED');
    await assert.rejects(bob.next((f) => f.type === 'message' && f.counter === 5), /frame timeout/);

    // The socket is still usable (a watch frame is not a relay frame).
    alice.send({ type: 'watch', users: ['bob_rl'] });
    await alice.next((f) => f.type === 'presence' && f.user === 'bob_rl');
  } finally {
    alice.ws.close(); bob.ws.close();
  }
});

test('the budget belongs to the user, not to the socket: a second tab does not reset it', async () => {
  const carol1 = openSocket(srv.wsUrl, issue_pq_jwt(9103, 'carol_rl'), { origin: ORIGIN });
  const dave = openSocket(srv.wsUrl, issue_pq_jwt(9104, 'dave_rl'), { origin: ORIGIN });
  await carol1.opened; await dave.opened;
  carol1.send({ type: 'watch', users: ['dave_rl'] });
  await carol1.next((f) => f.type === 'presence' && f.user === 'dave_rl');
  const sid = sidB64();
  try {
    for (let i = 0; i < 5; i++) carol1.send(chatFrame('dave_rl', sid, i));
    for (let i = 0; i < 5; i++) await dave.next((f) => f.type === 'message' && f.counter === i);

    const carol2 = openSocket(srv.wsUrl, issue_pq_jwt(9103, 'carol_rl'), { origin: ORIGIN });
    await carol2.opened;
    try {
      carol2.send(chatFrame('dave_rl', sid, 99));
      const err = await carol2.next((f) => f.type === 'error');
      assert.equal(err.code, 'RATE_LIMITED');
    } finally { carol2.ws.close(); }
  } finally {
    carol1.ws.close(); dave.ws.close();
  }
});

test('handshake flights have their own, stricter bucket', async () => {
  const erin = openSocket(srv.wsUrl, issue_pq_jwt(9105, 'erin_rl'), { origin: ORIGIN });
  const frank = openSocket(srv.wsUrl, issue_pq_jwt(9106, 'frank_rl'), { origin: ORIGIN });
  await erin.opened; await frank.opened;
  erin.send({ type: 'watch', users: ['frank_rl'] });
  await erin.next((f) => f.type === 'presence' && f.user === 'frank_rl');
  try {
    for (let i = 0; i < 2; i++) {
      erin.send({ type: 'hs_hello', to: 'frank_rl', sid: sidB64(), eA_pub: b64(32), sigA: b64(64) });
      await frank.next((f) => f.type === 'hs_hello');
    }
    erin.send({ type: 'hs_hello', to: 'frank_rl', sid: sidB64(), eA_pub: b64(32), sigA: b64(64) });
    assert.equal((await erin.next((f) => f.type === 'error')).code, 'RATE_LIMITED');
  } finally {
    erin.ws.close(); frank.ws.close();
  }
});

test('a socket that keeps flooding after being refused is closed with 1008', async () => {
  const gina = openSocket(srv.wsUrl, issue_pq_jwt(9107, 'gina_rl'), { origin: ORIGIN });
  await gina.opened;
  const sid = sidB64();
  // 5 allowed + 50 consecutive refusals (MAX_RATE_STRIKES) -> close.
  for (let i = 0; i < 55; i++) gina.send(chatFrame('nobody_rl', sid, i));
  assert.equal((await gina.closed).code, 1008);
});
