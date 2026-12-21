// test/integration/gateway.test.js
// -----------------------------------------------------------------------------
// WebSocket gateway (guide §7) with real sockets. No database needed: tokens
// are issued directly with issue_pq_jwt(), and both peers are online, so the
// relay never queries Postgres.
//
// Public / private accounts: at login the gateway reads users.is_public.
// These test users (ids 9001...) are not in any database, so the lookup finds
// nothing (or the database is unreachable) and the gateway FAILS CLOSED: every
// user here is treated as PRIVATE. Presence is therefore only received after
// a {type:"watch", users:[...]} frame naming the user exactly.
// -----------------------------------------------------------------------------
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { startServer, openSocket } from '../helpers.js';
import { issue_pq_jwt } from '../../middleware/jwt.js';
import pool from '../../db/db.js';

const ORIGIN = 'http://localhost:5173';
let srv;
before(async () => { srv = await startServer({ allowedOrigins: [ORIGIN] }); });
after(async () => { await srv.close(); await pool.end(); });

const b64 = (n) => crypto.randomBytes(n).toString('base64');
function sidB64() {
  const b = crypto.randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  return b.toString('base64');
}

test('first frame must be auth -> otherwise close 4401', async () => {
  const s = openSocket(srv.wsUrl);
  await s.opened;
  s.send({ type: 'hs_hello' });
  assert.equal((await s.closed).code, 4401);
});

test('invalid token -> close 4401', async () => {
  const s = openSocket(srv.wsUrl, 'eyJhbGciOiJub25lIn0.e30.');
  await s.opened;
  assert.equal((await s.closed).code, 4401);
});

test('Origin not in ALLOWED_ORIGINS is refused at the handshake', async () => {
  const s = openSocket(srv.wsUrl, null, { origin: 'https://evil.example' });
  await assert.rejects(s.opened, /HTTP 401|HTTP 403/);
});

test('presence + relay: `from` is set by the server, never by the client', async () => {
  const alice = openSocket(srv.wsUrl, issue_pq_jwt(9001, 'alice_gw'), { origin: ORIGIN });
  await alice.opened;
  alice.send({ type: 'watch', users: ['bob_gw'] });   // users are private here (see header)
  const bob = openSocket(srv.wsUrl, issue_pq_jwt(9002, 'bob_gw'), { origin: ORIGIN });
  await bob.opened;
  bob.send({ type: 'watch', users: ['alice_gw'] });   // to see Alice go offline below

  // Alice sees Bob come online.
  const p = await alice.next((f) => f.type === 'presence' && f.user === 'bob_gw');
  assert.equal(p.online, true);

  // Alice forges from:"mallory"; Bob must receive from:"alice_gw".
  alice.send({ type: 'hs_hello', to: 'bob_gw', sid: sidB64(), eA_pub: b64(32), sigA: b64(64), from: 'mallory' });
  const got = await bob.next((f) => f.type === 'hs_hello');
  assert.equal(got.from, 'alice_gw');

  // Wrong size: error frame then close 4400.
  alice.send({ type: 'hs_hello', to: 'bob_gw', sid: sidB64(), eA_pub: b64(31), sigA: b64(64) });
  const err = await alice.next((f) => f.type === 'error');
  assert.equal(err.code, 'INVALID_SIZE');
  assert.equal((await alice.closed).code, 4400);

  // Bob sees Alice go offline.
  const off = await bob.next((f) => f.type === 'presence' && f.user === 'alice_gw' && f.online === false);
  assert.equal(off.online, false);
  bob.ws.close();
  await bob.closed;
});

test('sending to yourself -> BAD_REQUEST, socket stays open', async () => {
  const a = openSocket(srv.wsUrl, issue_pq_jwt(9003, 'carol_gw'), { origin: ORIGIN });
  await a.opened;
  a.send({ type: 'hs_hello', to: 'carol_gw', sid: sidB64(), eA_pub: b64(32), sigA: b64(64) });
  const e = await a.next((f) => f.type === 'error');
  assert.equal(e.code, 'BAD_REQUEST');
  assert.equal(a.ws.readyState, a.ws.OPEN);
  a.ws.close();
  await a.closed;
});

test('multi-tab handshake is delivered to one owner and subsequent flights stay on that route', async () => {
  const alice = openSocket(srv.wsUrl, issue_pq_jwt(9010, 'alice_tabs'), {
    origin: ORIGIN, channel: 'chat', peer: 'bob_tabs',
  });
  await alice.opened;
  alice.send({ type: 'watch', users: ['bob_tabs'] });
  const bobPresence = openSocket(srv.wsUrl, issue_pq_jwt(9011, 'bob_tabs'), {
    origin: ORIGIN, channel: 'presence',
  });
  await bobPresence.opened;
  const bobChat = openSocket(srv.wsUrl, issue_pq_jwt(9011, 'bob_tabs'), {
    origin: ORIGIN, channel: 'chat', peer: 'alice_tabs',
  });
  await bobChat.opened;
  // Authentication is asynchronous (is_public lookup): a watch reply proves the
  // chat socket is registered before alice sends hs_hello.
  bobChat.send({ type: 'watch', users: ['alice_tabs'] });
  await bobChat.next((frame) => frame.type === 'presence' && frame.user === 'alice_tabs' && frame.online === true);
  await alice.next((frame) => frame.type === 'presence' && frame.user === 'bob_tabs' && frame.online === true);

  try {
    const sid = sidB64();
    alice.send({ type: 'hs_hello', to: 'bob_tabs', sid, eA_pub: b64(32), sigA: b64(64) });
    const hello = await bobChat.next((frame) => frame.type === 'hs_hello');
    assert.equal(hello.from, 'alice_tabs');
    await assert.rejects(
      bobPresence.next((frame) => frame.type === 'hs_hello', 100),
      /frame timeout/,
      'the same hello must not be broadcast to another tab',
    );

    // A competing tab cannot claim the SID even if it guesses it before the
    // selected chat socket has sent the first response.
    bobPresence.send({ type: 'hs_response', to: 'alice_tabs', sid, eB_pub: b64(32), ekB: b64(1184), sigB: b64(64) });
    const prematureOwnershipError = await bobPresence.next((frame) => frame.type === 'error');
    assert.equal(prematureOwnershipError.code, 'HANDSHAKE_OWNED');

    bobChat.send({ type: 'hs_response', to: 'alice_tabs', sid, eB_pub: b64(32), ekB: b64(1184), sigB: b64(64) });
    const response = await alice.next((frame) => frame.type === 'hs_response');
    assert.equal(response.from, 'bob_tabs');

    // A second tab cannot take over the session after the first response pins its owner.
    bobPresence.send({ type: 'hs_response', to: 'alice_tabs', sid, eB_pub: b64(32), ekB: b64(1184), sigB: b64(64) });
    const ownershipError = await bobPresence.next((frame) => frame.type === 'error');
    assert.equal(ownershipError.code, 'HANDSHAKE_OWNED');

    alice.send({ type: 'hs_finish', to: 'bob_tabs', sid, ct: b64(1088), sigA2: b64(64) });
    const finish = await bobChat.next((frame) => frame.type === 'hs_finish');
    assert.equal(finish.from, 'alice_tabs');
    await assert.rejects(
      bobPresence.next((frame) => frame.type === 'hs_finish', 100),
      /frame timeout/,
    );

    bobChat.send({ type: 'hs_confirm', to: 'alice_tabs', sid, proof: b64(32) });
    const confirm = await alice.next((frame) => frame.type === 'hs_confirm');
    assert.equal(confirm.from, 'bob_tabs');

    // Closing one tab must not mark the account offline while the other tab remains.
    bobChat.ws.close();
    await bobChat.closed;
    await assert.rejects(
      alice.next((frame) => frame.type === 'presence' && frame.user === 'bob_tabs' && frame.online === false, 100),
      /frame timeout/,
    );
    bobPresence.ws.close();
    await bobPresence.closed;
    const offline = await alice.next((frame) => frame.type === 'presence' && frame.user === 'bob_tabs' && frame.online === false);
    assert.equal(offline.online, false);
  } finally {
    alice.ws.close();
    bobPresence.ws.close();
    bobChat.ws.close();
  }
});

test('handshake route is discarded when its owner disconnects; stale SID cannot reach a new tab', async () => {
  const alice = openSocket(srv.wsUrl, issue_pq_jwt(9012, 'alice_route'), { origin: ORIGIN, channel: 'chat', peer: 'bob_route' });
  await alice.opened;
  alice.send({ type: 'watch', users: ['bob_route'] });
  const bobOne = openSocket(srv.wsUrl, issue_pq_jwt(9013, 'bob_route'), { origin: ORIGIN, channel: 'presence' });
  await bobOne.opened;
  await alice.next((frame) => frame.type === 'presence' && frame.user === 'bob_route' && frame.online === true);
  const sid = sidB64();
  try {
    alice.send({ type: 'hs_hello', to: 'bob_route', sid, eA_pub: b64(32), sigA: b64(64) });
    await bobOne.next((frame) => frame.type === 'hs_hello');
    bobOne.ws.close();
    await bobOne.closed;
    const bobTwo = openSocket(srv.wsUrl, issue_pq_jwt(9013, 'bob_route'), { origin: ORIGIN, channel: 'chat', peer: 'alice_route' });
    await bobTwo.opened;
    try {
      bobTwo.send({ type: 'hs_response', to: 'alice_route', sid, eB_pub: b64(32), ekB: b64(1184), sigB: b64(64) });
      const error = await bobTwo.next((frame) => frame.type === 'error');
      assert.equal(error.code, 'HANDSHAKE_ROUTE_EXPIRED');
      await assert.rejects(alice.next((frame) => frame.type === 'hs_response'), /frame timeout/);
    } finally {
      bobTwo.ws.close();
      await bobTwo.closed;
    }
  } finally {
    alice.ws.close();
  }
});

test('dashboard hello can hand off to the accepting chat socket in the same tab only', async () => {
  const alice = openSocket(srv.wsUrl, issue_pq_jwt(9014, 'alice_handoff'), {
    origin: ORIGIN, channel: 'chat', peer: 'bob_handoff', tabId: '1'.repeat(32),
  });
  await alice.opened;
  alice.send({ type: 'watch', users: ['bob_handoff'] });
  const bobTabId = '2'.repeat(32);
  const bobPresence = openSocket(srv.wsUrl, issue_pq_jwt(9015, 'bob_handoff'), {
    origin: ORIGIN, channel: 'presence', tabId: bobTabId,
  });
  await bobPresence.opened;
  await alice.next((frame) => frame.type === 'presence' && frame.user === 'bob_handoff' && frame.online === true);

  try {
    const sid = sidB64();
    alice.send({ type: 'hs_hello', to: 'bob_handoff', sid, eA_pub: b64(32), sigA: b64(64) });
    const hello = await bobPresence.next((frame) => frame.type === 'hs_hello');
    assert.equal(hello.from, 'alice_handoff');

    // Accepting the dashboard prompt creates a dedicated chat socket. It carries
    // the same per-tab ID, while a second browser tab has a different ID.
    const bobChat = openSocket(srv.wsUrl, issue_pq_jwt(9015, 'bob_handoff'), {
      origin: ORIGIN, channel: 'chat', peer: 'alice_handoff', tabId: bobTabId,
    });
    const bobOtherTab = openSocket(srv.wsUrl, issue_pq_jwt(9015, 'bob_handoff'), {
      origin: ORIGIN, channel: 'chat', peer: 'alice_handoff', tabId: '3'.repeat(32),
    });
    await Promise.all([bobChat.opened, bobOtherTab.opened]);

    bobOtherTab.send({ type: 'hs_response', to: 'alice_handoff', sid, eB_pub: b64(32), ekB: b64(1184), sigB: b64(64) });
    const rejected = await bobOtherTab.next((frame) => frame.type === 'error');
    assert.equal(rejected.code, 'HANDSHAKE_OWNED');

    bobChat.send({ type: 'hs_response', to: 'alice_handoff', sid, eB_pub: b64(32), ekB: b64(1184), sigB: b64(64) });
    const response = await alice.next((frame) => frame.type === 'hs_response');
    assert.equal(response.from, 'bob_handoff');

    alice.send({ type: 'hs_finish', to: 'bob_handoff', sid, ct: b64(1088), sigA2: b64(64) });
    const finish = await bobChat.next((frame) => frame.type === 'hs_finish');
    assert.equal(finish.from, 'alice_handoff');
    bobChat.send({ type: 'hs_confirm', to: 'alice_handoff', sid, proof: b64(32) });
    const confirm = await alice.next((frame) => frame.type === 'hs_confirm');
    assert.equal(confirm.from, 'bob_handoff');

    bobChat.ws.close();
    bobOtherTab.ws.close();
    bobPresence.ws.close();
    await Promise.all([bobChat.closed, bobOtherTab.closed, bobPresence.closed]);
  } finally {
    alice.ws.close();
  }
});

// Public / private accounts ------------------------------------------
test('private users: presence only reaches sockets that watch them by exact name', async () => {
  const dave = openSocket(srv.wsUrl, issue_pq_jwt(9021, 'dave_gw'), { origin: ORIGIN });
  await dave.opened;
  const erin = openSocket(srv.wsUrl, issue_pq_jwt(9022, 'erin_gw'), { origin: ORIGIN });
  await erin.opened;

  // Dave doesn't watch Erin (private): no presence frame about her.
  await assert.rejects(
    dave.next((f) => f.type === 'presence' && f.user === 'erin_gw', 500),
    /frame timeout/,
  );

  // Once Dave names her exactly, he gets her current state right away.
  dave.send({ type: 'watch', users: ['erin_gw'] });
  const on = await dave.next((f) => f.type === 'presence' && f.user === 'erin_gw');
  assert.equal(on.online, true);

  // A malformed watch frame is a bad frame: error, then close 4400.
  erin.send({ type: 'watch', users: ['Not Valid!'] });
  const err = await erin.next((f) => f.type === 'error');
  assert.equal(err.code, 'BAD_REQUEST');
  assert.equal((await erin.closed).code, 4400);

  // Dave still watches Erin, so he sees her go offline.
  const off = await dave.next((f) => f.type === 'presence' && f.user === 'erin_gw' && f.online === false);
  assert.equal(off.online, false);
  dave.ws.close();
  await dave.closed;
});
