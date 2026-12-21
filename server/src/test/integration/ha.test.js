// test/integration/ha.test.js
// -----------------------------------------------------------------------------
// HIGH AVAILABILITY: two (or three) gateways, each with its OWN sockets and its
// own HTTP server, sharing state only through Redis. Alice is connected to
// instance A and Bob to instance B; everything must work as on one server.
//
// Needs a Redis: TEST_REDIS_URL=redis://127.0.0.1:6379 npm test   (else skipped).
// Every test uses a private key prefix, so tests never see each other's state.
// No PostgreSQL: users are not in a database, the gateway treats them as
// private (fail closed), so presence is observed through {type:"watch"}.
// -----------------------------------------------------------------------------
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import Redis from 'ioredis';
import { startServer, openSocket, hasRedis, makeRedisCluster } from '../helpers.js';
import { createRedisRelayBudget, createRedisWatchBudget } from '../../lib/budgets_redis.js';
import { issue_pq_jwt } from '../../middleware/jwt.js';
import pool from '../../db/db.js';

const skip = !hasRedis();
const ORIGIN = 'http://localhost:5173';
const b64 = (n) => crypto.randomBytes(n).toString('base64');
const sidB64 = () => {
  const b = crypto.randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  return b.toString('base64');
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let admin;                 // direct Redis client of the test
const servers = [];
const clusters = [];
const extraRedis = [];
before(() => { if (!skip) admin = new Redis(process.env.TEST_REDIS_URL); });
after(async () => {
  for (const s of servers) await s.close().catch(() => {});
  for (const c of clusters) await c.stop().catch(() => {});
  for (const r of extraRedis) await r.quit().catch(() => {});
  await admin?.quit();
  await pool.end();
});

/** n instances sharing one prefix. */
async function startCluster(n = 2, opts = {}) {
  const prefix = `ha${crypto.randomBytes(4).toString('hex')}:`;
  const nodes = [];
  for (let i = 0; i < n; i++) {
    const cluster = await makeRedisCluster({ prefix, instanceId: `inst${i}`, ...opts.cluster });
    clusters.push(cluster);
    const srv = await startServer({ allowedOrigins: [ORIGIN], cluster, relayBudget: opts.relayBudget?.(prefix) });
    servers.push(srv);
    nodes.push({ srv, cluster });
  }
  return { prefix, nodes };
}

const connect = (node, id, name, ctx = {}) =>
  openSocket(node.srv.wsUrl, issue_pq_jwt(id, name), { origin: ORIGIN, ...ctx });

test('presence crosses instances in both directions, including going offline', { skip }, async () => {
  const { nodes: [A, B] } = await startCluster();
  const alice = connect(A, 8001, 'alice_ha1');
  await alice.opened;
  alice.send({ type: 'watch', users: ['bob_ha1'] });
  const bob = connect(B, 8002, 'bob_ha1');
  await bob.opened;
  bob.send({ type: 'watch', users: ['alice_ha1'] });

  assert.equal((await alice.next((f) => f.type === 'presence' && f.user === 'bob_ha1')).online, true);
  assert.equal((await bob.next((f) => f.type === 'presence' && f.user === 'alice_ha1')).online, true);

  bob.ws.close();
  assert.equal((await alice.next((f) => f.type === 'presence' && f.user === 'bob_ha1' && f.online === false)).online, false);
  alice.ws.close();
});

test('a user with tabs on two instances goes offline only when the LAST tab closes', async (t) => {
  if (skip) return t.skip();
  const { nodes: [A, B] } = await startCluster();
  const watcher = connect(A, 8010, 'watch_ha2');
  await watcher.opened;
  watcher.send({ type: 'watch', users: ['bob_ha2'] });
  const tab1 = connect(A, 8011, 'bob_ha2');
  const tab2 = connect(B, 8011, 'bob_ha2');
  await tab1.opened; await tab2.opened;
  await watcher.next((f) => f.type === 'presence' && f.user === 'bob_ha2' && f.online === true);
  // wait until BOTH tabs are registered (the socket opens before authentication ends)
  for (let i = 0; i < 40 && (await A.cluster.lookup('bob_ha2'))?.sockets.length !== 2; i++) await sleep(50);
  assert.equal((await A.cluster.lookup('bob_ha2')).sockets.length, 2);
  tab1.ws.close(); await tab1.closed;
  await assert.rejects(
    watcher.next((f) => f.type === 'presence' && f.user === 'bob_ha2' && f.online === false, 400), /frame timeout/);
  tab2.ws.close();
  await watcher.next((f) => f.type === 'presence' && f.user === 'bob_ha2' && f.online === false);
  watcher.ws.close();
});

test('relayed messages reach EVERY tab of the recipient, on every instance', { skip }, async () => {
  const { nodes: [A, B, C] } = await startCluster(3);
  const alice = connect(A, 8021, 'alice_ha3');
  const bobB = connect(B, 8022, 'bob_ha3');
  const bobC = connect(C, 8022, 'bob_ha3');
  await Promise.all([alice.opened, bobB.opened, bobC.opened]);
  alice.send({ type: 'watch', users: ['bob_ha3'] });
  await alice.next((f) => f.type === 'presence' && f.user === 'bob_ha3');

  const sid = sidB64();
  alice.send({ type: 'message', to: 'bob_ha3', sid, epoch: 0, counter: 1, nonce: b64(24), ct: b64(32), from: 'mallory' });
  const [m1, m2] = await Promise.all([bobB.next((f) => f.type === 'message'), bobC.next((f) => f.type === 'message')]);
  assert.equal(m1.from, 'alice_ha3');
  assert.equal(m2.from, 'alice_ha3');
  [alice, bobB, bobC].forEach((s) => s.ws.close());
});

test('full 4-flight handshake with initiator and responder on different instances', { skip }, async () => {
  const { nodes: [A, B] } = await startCluster();
  const alice = connect(A, 8031, 'alice_ha4', { channel: 'chat', peer: 'bob_ha4' });
  const bobDash = connect(B, 8032, 'bob_ha4', { channel: 'presence', tabId: '2'.repeat(32) });
  await alice.opened; await bobDash.opened;
  alice.send({ type: 'watch', users: ['bob_ha4'] });
  await alice.next((f) => f.type === 'presence' && f.user === 'bob_ha4');
  // Bob accepts in a dedicated chat socket of the same tab, on instance A this time.
  const bobChat = connect(A, 8032, 'bob_ha4', { channel: 'chat', peer: 'alice_ha4', tabId: '2'.repeat(32) });
  await bobChat.opened;
  bobChat.send({ type: 'watch', users: ['alice_ha4'] });
  await bobChat.next((f) => f.type === 'presence' && f.user === 'alice_ha4');

  const sid = sidB64();
  alice.send({ type: 'hs_hello', to: 'bob_ha4', sid, eA_pub: b64(32), sigA: b64(64) });
  // The hello goes to the chat socket already open on Alice (same tab id logic): it is a CHAT socket for peer alice.
  const hello = await bobChat.next((f) => f.type === 'hs_hello');
  assert.equal(hello.from, 'alice_ha4');

  // The dashboard socket (instance B) cannot steal the SID...
  bobDash.send({ type: 'hs_response', to: 'alice_ha4', sid, eB_pub: b64(32), ekB: b64(1184), sigB: b64(64) });
  assert.equal((await bobDash.next((f) => f.type === 'error')).code, 'HANDSHAKE_OWNED');

  // ... the selected chat socket answers, then flights 3 and 4 follow the pinned route.
  bobChat.send({ type: 'hs_response', to: 'alice_ha4', sid, eB_pub: b64(32), ekB: b64(1184), sigB: b64(64) });
  assert.equal((await alice.next((f) => f.type === 'hs_response')).from, 'bob_ha4');
  alice.send({ type: 'hs_finish', to: 'bob_ha4', sid, ct: b64(1088), sigA2: b64(64) });
  assert.equal((await bobChat.next((f) => f.type === 'hs_finish')).from, 'alice_ha4');
  bobChat.send({ type: 'hs_confirm', to: 'alice_ha4', sid, proof: b64(32) });
  assert.equal((await alice.next((f) => f.type === 'hs_confirm')).from, 'bob_ha4');

  // The route is gone after the confirmation.
  bobChat.send({ type: 'hs_confirm', to: 'alice_ha4', sid, proof: b64(32) });
  assert.equal((await bobChat.next((f) => f.type === 'error')).code, 'HANDSHAKE_ROUTE_EXPIRED');
  [alice, bobDash, bobChat].forEach((s) => s.ws.close());
});

test('handshake: dashboard on instance B receives the hello, hands off to the chat socket on instance A', { skip }, async () => {
  const { nodes: [A, B] } = await startCluster();
  const tab = '3'.repeat(32);
  const alice = connect(A, 8041, 'alice_ha5', { channel: 'chat', peer: 'bob_ha5' });
  const bobDash = connect(B, 8042, 'bob_ha5', { channel: 'presence', tabId: tab });
  await alice.opened; await bobDash.opened;
  alice.send({ type: 'watch', users: ['bob_ha5'] });
  await alice.next((f) => f.type === 'presence' && f.user === 'bob_ha5');
  const sid = sidB64();
  alice.send({ type: 'hs_hello', to: 'bob_ha5', sid, eA_pub: b64(32), sigA: b64(64) });
  await bobDash.next((f) => f.type === 'hs_hello');
  const bobChat = connect(A, 8042, 'bob_ha5', { channel: 'chat', peer: 'alice_ha5', tabId: tab });
  await bobChat.opened;
  bobChat.send({ type: 'watch', users: ['alice_ha5'] });
  await bobChat.next((f) => f.type === 'presence' && f.user === 'alice_ha5');
  bobChat.send({ type: 'hs_response', to: 'alice_ha5', sid, eB_pub: b64(32), ekB: b64(1184), sigB: b64(64) });
  assert.equal((await alice.next((f) => f.type === 'hs_response')).from, 'bob_ha5');
  // Another tab (other tab id) cannot take over.
  const intruder = connect(B, 8042, 'bob_ha5', { channel: 'chat', peer: 'alice_ha5', tabId: '4'.repeat(32) });
  await intruder.opened;
  intruder.send({ type: 'hs_response', to: 'alice_ha5', sid, eB_pub: b64(32), ekB: b64(1184), sigB: b64(64) });
  assert.equal((await intruder.next((f) => f.type === 'error')).code, 'HANDSHAKE_OWNED');
  [alice, bobDash, bobChat, intruder].forEach((s) => s.ws.close());
});

test('the pinned responder disconnecting (other instance) retires the route', { skip }, async () => {
  const { nodes: [A, B] } = await startCluster();
  const alice = connect(A, 8051, 'alice_ha6', { channel: 'chat', peer: 'bob_ha6' });
  const bob = connect(B, 8052, 'bob_ha6', { channel: 'chat', peer: 'alice_ha6' });
  await alice.opened; await bob.opened;
  alice.send({ type: 'watch', users: ['bob_ha6'] });
  await alice.next((f) => f.type === 'presence' && f.user === 'bob_ha6');
  const sid = sidB64();
  alice.send({ type: 'hs_hello', to: 'bob_ha6', sid, eA_pub: b64(32), sigA: b64(64) });
  await bob.next((f) => f.type === 'hs_hello');
  bob.send({ type: 'hs_response', to: 'alice_ha6', sid, eB_pub: b64(32), ekB: b64(1184), sigB: b64(64) });
  await alice.next((f) => f.type === 'hs_response');
  bob.ws.close(); await bob.closed;
  await sleep(150);
  // Bob comes back (on instance A this time): the old route must NOT lead to him.
  const bobAgain = connect(A, 8052, 'bob_ha6', { channel: 'chat', peer: 'alice_ha6' });
  await bobAgain.opened;
  bobAgain.send({ type: 'watch', users: ['alice_ha6'] });
  await bobAgain.next((f) => f.type === 'presence' && f.user === 'alice_ha6');
  alice.send({ type: 'hs_finish', to: 'bob_ha6', sid, ct: b64(1088), sigA2: b64(64) });
  assert.equal((await alice.next((f) => f.type === 'error')).code, 'HANDSHAKE_ROUTE_EXPIRED');
  await assert.rejects(bobAgain.next((f) => f.type === 'hs_finish', 300), /frame timeout/);
  alice.ws.close(); bobAgain.ws.close();
});

test('relay budget is SHARED: a user cannot get a fresh budget by landing on another instance', { skip }, async () => {
  const classes = { interactive: { capacity: 2, refillPerSec: 0.001 }, message: { capacity: 5, refillPerSec: 0.001 } };
  const { nodes: [A, B] } = await startCluster(2, {
    relayBudget: (prefix) => {
      const r = new Redis(process.env.TEST_REDIS_URL);
      extraRedis.push(r);
      return createRedisRelayBudget({ redis: r, prefix, classes });
    },
  });
  // (each node got its own budget object, same Redis keys -> same counters)
  const aliceA = connect(A, 8061, 'alice_ha7');
  const aliceB = connect(B, 8061, 'alice_ha7');
  const bob = connect(B, 8062, 'bob_ha7');
  await Promise.all([aliceA.opened, aliceB.opened, bob.opened]);
  aliceA.send({ type: 'watch', users: ['bob_ha7'] });
  await aliceA.next((f) => f.type === 'presence');
  const frame = (c) => ({ type: 'message', to: 'bob_ha7', sid: sidB64(), epoch: 0, counter: c, nonce: b64(24), ct: b64(32) });
  for (let i = 0; i < 3; i++) aliceA.send(frame(i));
  for (let i = 3; i < 6; i++) aliceB.send(frame(i));
  // 5 allowed in total (3 + 2), the 6th refused.
  // (frames of the two sockets are handled in parallel: the refused one may be on either)
  const isLimited = (f) => f.type === 'error' && f.code === 'RATE_LIMITED';
  const err = await Promise.race([aliceA.next(isLimited), aliceB.next(isLimited)]);
  assert.match(err.message, /retry in \d+ s/);
  await sleep(200);
  let got = 0;
  for (;;) { try { await bob.next((f) => f.type === 'message', 300); got++; } catch { break; } }
  assert.equal(got, 5);
  [aliceA, aliceB, bob].forEach((s) => s.ws.close());
});

test('watch budget is shared too (names bucket) and uses the same answers as the memory version', { skip }, async () => {
  const redis = new Redis(process.env.TEST_REDIS_URL);
  const prefix = `wb${crypto.randomBytes(3).toString('hex')}:`;
  const wb = createRedisWatchBudget({ redis, prefix, capacity: 5, refillPerSec: 0.001, maxFrames: 3 });
  assert.deepEqual(await wb.check(1, ['a1x', 'b1x', 'c1x']), { ok: true });
  assert.deepEqual(await wb.check(1, ['a1x', 'b1x', 'c1x']), { ok: true });        // already seen: free
  const r = await wb.check(1, ['a1x', 'd1x', 'e1x', 'f1x']);                        // 3 new names, 2 tokens left
  assert.equal(r.ok, false); assert.equal(r.reason, 'names');
  assert.equal((await wb.check(1, ['a1x'])).ok, false);                             // 4th frame in the window
  assert.equal((await wb.check(1, ['a1x'])).reason, 'frames');
  assert.deepEqual(await wb.check(2, ['a1x', 'b1x']), { ok: true });                // other user: own budget
  await redis.quit();
});

test('a dead instance is reaped: its users go offline for everybody', { skip }, async () => {
  const prefix = `ha${crypto.randomBytes(4).toString('hex')}:`;
  const A = { cluster: await makeRedisCluster({ prefix, instanceId: 'live', beatMs: 100, deadMs: 600 }) };
  clusters.push(A.cluster);
  A.srv = await startServer({ allowedOrigins: [ORIGIN], cluster: A.cluster }); servers.push(A.srv);
  // The doomed instance never beats again after start (beatMs huge): it will look dead.
  const D = { cluster: await makeRedisCluster({ prefix, instanceId: 'doomed', beatMs: 1e9, deadMs: 600 }) };
  clusters.push(D.cluster);
  D.srv = await startServer({ allowedOrigins: [ORIGIN], cluster: D.cluster }); servers.push(D.srv);

  const alice = connect(A, 8071, 'alice_ha8');
  await alice.opened;
  alice.send({ type: 'watch', users: ['ghost_ha8'] });
  const ghost = connect(D, 8072, 'ghost_ha8');
  await ghost.opened;
  await alice.next((f) => f.type === 'presence' && f.user === 'ghost_ha8' && f.online === true);
  assert.ok((await A.cluster.onlineAmong([8072])).has(8072));

  // ~1 s without a beat from "doomed": A's reaper announces it.
  const off = await alice.next((f) => f.type === 'presence' && f.user === 'ghost_ha8' && f.online === false, 4000);
  assert.equal(off.online, false);
  assert.equal((await A.cluster.onlineAmong([8072])).has(8072), false);
  assert.equal(await A.cluster.lookup('ghost_ha8'), null);
  alice.ws.close(); ghost.ws.close();
});

test('visibility changes and inbox pushes go through whichever instance serves the HTTP call', { skip }, async () => {
  const { nodes: [A, B] } = await startCluster();
  const alice = connect(A, 8081, 'alice_ha9');       // does NOT watch bob
  const bob = connect(B, 8082, 'bob_ha9');
  await alice.opened; await bob.opened;
  await sleep(150);
  await assert.rejects(alice.next((f) => f.type === 'presence' && f.user === 'bob_ha9', 300), /frame timeout/); // private: invisible

  await A.srv.gateway.setVisibility(8082, true);      // PATCH handled by instance A, Bob lives on B
  assert.equal((await alice.next((f) => f.type === 'presence' && f.user === 'bob_ha9')).online, true);

  await A.srv.gateway.setVisibility(8082, false);
  const hidden = await alice.next((f) => f.type === 'presence' && f.user === 'bob_ha9');
  assert.equal(hidden.hidden, true);

  await A.srv.gateway.notifyInbox(8082, 77, 'alice_ha9');   // POST /messages handled by A
  const inbox = await bob.next((f) => f.type === 'inbox');
  assert.deepEqual([inbox.id, inbox.from], ['77', 'alice_ha9']);
  [alice, bob].forEach((s) => s.ws.close());
});

test('Redis loses its data: instances re-register their sockets by themselves', { skip }, async () => {
  const { prefix, nodes: [A, B] } = await startCluster();
  const alice = connect(A, 8091, 'alice_ha10');
  const bob = connect(B, 8092, 'bob_ha10');
  await alice.opened; await bob.opened;
  await sleep(150);
  assert.ok(await A.cluster.lookup('bob_ha10'));

  const keys = await admin.keys(`${prefix}*`);
  await admin.del(...keys);                              // "Redis restarted empty"
  assert.equal(await A.cluster.lookup('bob_ha10'), null);
  await admin.client('KILL', 'TYPE', 'normal', 'SKIPME', 'yes');   // connections drop and come back
  let found = null;
  for (let i = 0; i < 40 && !found; i++) { await sleep(100); found = await A.cluster.lookup('bob_ha10'); }
  assert.ok(found, 'bob is registered again');
  assert.ok(await B.cluster.lookup('alice_ha10'));
  [alice, bob].forEach((s) => s.ws.close());
});

test('shutting an instance down releases its users at once (no ghost)', { skip }, async () => {
  const { nodes: [A, B] } = await startCluster();
  const alice = connect(A, 8101, 'alice_ha11');
  alice.opened.then(() => alice.send({ type: 'watch', users: ['bob_ha11'] }));
  const bob = connect(B, 8102, 'bob_ha11');
  await alice.opened; await bob.opened;
  await alice.next((f) => f.type === 'presence' && f.user === 'bob_ha11' && f.online === true);
  const closed = await (async () => { await B.srv.close(); return (await bob.closed).code; })();
  assert.equal(closed, 1001);
  assert.equal((await alice.next((f) => f.type === 'presence' && f.user === 'bob_ha11' && f.online === false)).online, false);
  alice.ws.close();
});
