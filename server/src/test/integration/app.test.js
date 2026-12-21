// test/integration/app.test.js
// -----------------------------------------------------------------------------
// HTTP behaviour that does NOT need a database: routing, input validation
// (which runs before any SQL), error format, security headers.
// Runs everywhere, including CI without Postgres.
// -----------------------------------------------------------------------------
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, post, get, hasDb } from '../helpers.js';
import pool from '../../db/db.js';

let srv;
before(async () => { srv = await startServer(); });
after(async () => { await srv.close(); await pool.end(); });

test('unknown route -> 404 JSON', async () => {
  const r = await get(srv.base, '/nope');
  assert.equal(r.status, 404);
  assert.equal(r.body.error, 'not_found');
});

test('invalid JSON -> 400, no stack trace', async () => {
  const r = await post(srv.base, '/auth/challenge', '{not json');
  assert.equal(r.status, 400);
  assert.equal(r.body.error, 'invalid_input');
  assert.doesNotMatch(JSON.stringify(r.body), /at .*\.js/);
});

test('body over the /auth limit (16 KB) -> 413', async () => {
  const r = await post(srv.base, '/auth/challenge', { username: 'a'.repeat(20_000) });
  assert.equal(r.status, 413);
});

test('helmet headers are set, X-Powered-By is not', async () => {
  const res = await fetch(srv.base + '/');
  assert.equal(res.headers.get('x-powered-by'), null);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.ok(res.headers.get('content-security-policy'));
});

test('register: malformed input is refused before any SQL', async () => {
  const cases = [
    { username: 'Alice' },                                   // uppercase
    { username: 'alice', sign_pub: 'AAAA' },                 // wrong size
    { username: 'alice', sign_pub: '!!!!' },                 // not base64
  ];
  for (const body of cases) {
    const r = await post(srv.base, '/auth/register', body);
    assert.equal(r.status, 400, JSON.stringify(body));
  }
});

test('verify: wrong nonce/signature size -> 400', async () => {
  const r = await post(srv.base, '/auth/verify', {
    username: 'alice', nonce: Buffer.alloc(31).toString('base64'), signature: Buffer.alloc(64).toString('base64'),
  });
  assert.equal(r.status, 400);
});

test('/users and /messages require a token', async () => {
  assert.equal((await get(srv.base, '/users')).status, 401);
  assert.equal((await get(srv.base, '/messages')).status, 401);
  assert.equal((await post(srv.base, '/messages', {})).status, 401);
  assert.equal((await get(srv.base, '/users', 'not.a.token')).status, 401);
});

test('TRUST_PROXY: a count, a name, and "true" (= 1 hop) all work; empty leaves it off', async () => {
  const { createApp } = await import('../../app.js');
  const read = (v) => {
    const saved = process.env.TRUST_PROXY;
    if (v === undefined) delete process.env.TRUST_PROXY; else process.env.TRUST_PROXY = v;
    try { return createApp().get('trust proxy'); } finally {
      if (saved === undefined) delete process.env.TRUST_PROXY; else process.env.TRUST_PROXY = saved;
    }
  };
  assert.equal(read('1'), 1);
  assert.equal(read('2'), 2);
  assert.equal(read('true'), 1);          // used to become NaN, i.e. silently disabled
  assert.equal(read('loopback'), 'loopback');
  assert.equal(read(undefined), false);
});

test('/health reports the database state in the guide format', { skip: hasDb() }, async () => {
  // Without TEST_DATABASE_URL the setup points at a dead port: 503.
  const r = await get(srv.base, '/health');
  assert.equal(r.status, 503);
  assert.deepEqual(r.body, { status: 'error', db: false });
});
