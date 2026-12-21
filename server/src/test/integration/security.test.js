// test/integration/security.test.js
// -----------------------------------------------------------------------------
// Security tests that need PostgreSQL (guide §9.2, §9.3; audit §3 line 3).
//
// SKIPPED unless TEST_DATABASE_URL is set. Use a THROWAWAY database: every
// table is emptied before the tests. See test/README.md for the 3 commands.
//
//   - challenge-response: replayed nonce -> 401, expired nonce -> 401,
//     wrong signature burns the nonce, a signature can't be reused for
//     another username
//   - messages: anti-replay UNIQUE, idempotent retry, conflict -> 409,
//     a user can't read or delete someone else's mailbox
//   - SQL scan: the plaintext never appears anywhere in the database
//   - constraints: the DATABASE refuses wrong sizes / bad usernames even
//     without the Node checks
//   - least privilege (if TEST_APP_DATABASE_URL is set): the app role can't
//     DROP, UPDATE a ciphertext, or move a nonce's expiry
// -----------------------------------------------------------------------------
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import pg from 'pg';
import pool from '../../db/db.js';
import {
  hasDb, startServer, post, get, makeIdentity, signChallenge, login, uniqueName, openSocket,
} from '../helpers.js';

const skip = !hasDb() && 'TEST_DATABASE_URL not set';

let srv;

before(async () => {
  if (skip) return;
  // Create the schema on an empty test database (same file Docker uses).
  const { rows } = await pool.query(`SELECT to_regclass('public.users') AS t`);
  if (!rows[0].t) {
    await pool.query(fs.readFileSync(new URL('../../db/init/01_schema.sql', import.meta.url), 'utf8'));
  }
  await pool.query('TRUNCATE messages, refresh_tokens, auth_challenges, users RESTART IDENTITY CASCADE');
  srv = await startServer();
});

after(async () => {
  if (srv) await srv.close();
  await pool.end();
});

// A message body for POST /messages. The ciphertext is real ChaCha20-Poly1305
// output of `plaintext` (the client uses XChaCha20; for the server both are
// opaque bytes, which is exactly what we test).
function encryptedMessage(to, plaintext, { sessionId = crypto.randomUUID(), epoch = 0, counter = 0 } = {}) {
  const key = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('chacha20-poly1305', key, iv, { authTagLength: 16 });
  const ct = Buffer.concat([c.update(plaintext, 'utf8'), c.final(), c.getAuthTag()]);
  return {
    to,
    session_id: sessionId,
    epoch,
    counter,
    header: crypto.randomBytes(32).toString('base64'),
    nonce: crypto.randomBytes(24).toString('base64'),
    ciphertext: ct.toString('base64'),
  };
}

// Postgres error code of a failed query.
async function pgCode(promise) {
  try { await promise; return null; } catch (e) { return e.code; }
}

// ===========================================================================
describe('authentication (guide §2)', { skip }, () => {
  test('register -> 201, same username again -> 409', async () => {
    const id = makeIdentity(uniqueName('reg'));
    assert.equal((await post(srv.base, '/auth/register', id.bundle)).status, 201);
    assert.equal((await post(srv.base, '/auth/register', id.bundle)).status, 409);
  });

  test('register with a bundle_sig from another key -> 400', async () => {
    const a = makeIdentity(uniqueName('sig'));
    const b = makeIdentity(uniqueName('sig'));
    const forged = { ...a.bundle, bundle_sig: b.bundle.bundle_sig };
    assert.equal((await post(srv.base, '/auth/register', forged)).status, 400);
  });

  test('replayed nonce -> 401 (single use, guide §9.3)', async () => {
    const id = makeIdentity(uniqueName('rep'));
    await post(srv.base, '/auth/register', id.bundle);
    const ch = await post(srv.base, '/auth/challenge', { username: id.username });
    const body = { username: id.username, nonce: ch.body.nonce, signature: signChallenge(id, ch.body.nonce) };

    assert.equal((await post(srv.base, '/auth/verify', body)).status, 200);
    const replay = await post(srv.base, '/auth/verify', body);
    assert.equal(replay.status, 401);
    assert.equal(replay.body.error, 'invalid_challenge');
  });

  test('two parallel verify with one nonce: exactly one succeeds', async () => {
    const id = makeIdentity(uniqueName('race'));
    await post(srv.base, '/auth/register', id.bundle);
    const ch = await post(srv.base, '/auth/challenge', { username: id.username });
    const body = { username: id.username, nonce: ch.body.nonce, signature: signChallenge(id, ch.body.nonce) };
    const results = await Promise.all(Array.from({ length: 5 }, () => post(srv.base, '/auth/verify', body)));
    assert.equal(results.filter((r) => r.status === 200).length, 1);
  });

  test('wrong signature -> 401, and the nonce is burned anyway', async () => {
    const id = makeIdentity(uniqueName('bad'));
    await post(srv.base, '/auth/register', id.bundle);
    const ch = await post(srv.base, '/auth/challenge', { username: id.username });
    const wrong = { username: id.username, nonce: ch.body.nonce, signature: Buffer.alloc(64, 1).toString('base64') };
    assert.equal((await post(srv.base, '/auth/verify', wrong)).status, 401);

    const good = { ...wrong, signature: signChallenge(id, ch.body.nonce) };
    assert.equal((await post(srv.base, '/auth/verify', good)).status, 401);
  });

  test('expired nonce -> 401', async () => {
    const id = makeIdentity(uniqueName('exp'));
    await post(srv.base, '/auth/register', id.bundle);
    const ch = await post(srv.base, '/auth/challenge', { username: id.username });
    await pool.query(`UPDATE auth_challenges SET expires_at = now() - interval '1 second'
                       WHERE nonce = $1`, [Buffer.from(ch.body.nonce, 'base64')]);
    const r = await post(srv.base, '/auth/verify', {
      username: id.username, nonce: ch.body.nonce, signature: signChallenge(id, ch.body.nonce),
    });
    assert.equal(r.status, 401);
  });

  test("a nonce issued for alice can't be used to log in as bob", async () => {
    const alice = makeIdentity(uniqueName('al'));
    const bob = makeIdentity(uniqueName('bo'));
    await post(srv.base, '/auth/register', alice.bundle);
    await post(srv.base, '/auth/register', bob.bundle);
    const ch = await post(srv.base, '/auth/challenge', { username: alice.username });
    const r = await post(srv.base, '/auth/verify', {
      username: bob.username, nonce: ch.body.nonce, signature: signChallenge(bob, ch.body.nonce),
    });
    assert.equal(r.status, 401);
  });

  test('refresh cookie rotates; an immediate reuse gets 409 (grace window)', async () => {
    const id = makeIdentity(uniqueName('rt'));
    await post(srv.base, '/auth/register', id.bundle);
    const ch = await post(srv.base, '/auth/challenge', { username: id.username });
    const v = await post(srv.base, '/auth/verify', {
      username: id.username, nonce: ch.body.nonce, signature: signChallenge(id, ch.body.nonce),
    });
    const cookie = v.headers.get('set-cookie').split(';')[0];   // "rt=..."
    assert.match(v.headers.get('set-cookie'), /HttpOnly/i);

    const r1 = await fetch(srv.base + '/auth/refresh', { method: 'POST', headers: { cookie } });
    assert.equal(r1.status, 200);
    const r2 = await fetch(srv.base + '/auth/refresh', { method: 'POST', headers: { cookie } });
    assert.equal(r2.status, 409);
  });
});

// ===========================================================================
describe('messages (store-and-forward, anti-replay)', { skip }, () => {
  let alice, bob, tA, tB;
  before(async () => {
    if (skip) return;
    alice = makeIdentity(uniqueName('ma'));
    bob = makeIdentity(uniqueName('mb'));
    tA = await login(srv.base, alice);
    tB = await login(srv.base, bob);
  });

  test('store -> 201, identical retry -> 200, same counter other bytes -> 409', async () => {
    const msg = encryptedMessage(bob.username, 'hello');
    const r1 = await post(srv.base, '/messages', msg, tA);
    assert.equal(r1.status, 201);

    const r2 = await post(srv.base, '/messages', msg, tA);
    assert.equal(r2.status, 200);
    assert.equal(r2.body.duplicate, true);
    assert.equal(r2.body.id, r1.body.id);

    const replay = { ...encryptedMessage(bob.username, 'other'), session_id: msg.session_id };
    assert.equal((await post(srv.base, '/messages', replay, tA)).status, 409);
  });

  test('12-byte nonce is refused (XChaCha20 only)', async () => {
    const msg = { ...encryptedMessage(bob.username, 'x'), nonce: crypto.randomBytes(12).toString('base64') };
    assert.equal((await post(srv.base, '/messages', msg, tA)).status, 400);
  });

  test("bob fetches his mail; alice can't read or ack it", async () => {
    const sent = await post(srv.base, '/messages', encryptedMessage(bob.username, 'for bob'), tA);
    const id = sent.body.id;

    const mine = await get(srv.base, '/messages', tB);
    assert.ok(mine.body.messages.some((m) => m.id === id && m.from === alice.username));

    const theirs = await get(srv.base, '/messages', tA);
    assert.ok(!theirs.body.messages.some((m) => m.id === id));

    const ackByAlice = await post(srv.base, '/messages/ack', { ids: [id] }, tA);
    assert.equal(ackByAlice.body.deleted, 0);

    const ackByBob = await post(srv.base, '/messages/ack', { ids: [id] }, tB);
    assert.equal(ackByBob.body.deleted, 1);
  });

  test('online receiver gets an {type:"inbox"} push', async () => {
    const sock = openSocket(srv.wsUrl, tB);
    await sock.opened;
    await new Promise((r) => setTimeout(r, 50));          // auth frame processed
    const sent = await post(srv.base, '/messages', encryptedMessage(bob.username, 'ping'), tA);
    const push = await sock.next((f) => f.type === 'inbox');
    assert.equal(push.id, String(sent.body.id));
    assert.equal(push.from, alice.username);
    sock.ws.close();
    await sock.closed;
  });

  test('SQL scan: the plaintext is nowhere in the database (guide §4)', async () => {
    const SECRET = `TOP-SECRET-${crypto.randomBytes(8).toString('hex')}`;
    await post(srv.base, '/messages', encryptedMessage(bob.username, SECRET), tA);

    // Search every bytea and text column of messages for the plaintext bytes.
    const { rows } = await pool.query(
      `SELECT count(*)::int AS n FROM messages
        WHERE position($1::bytea IN ciphertext) > 0
           OR position($1::bytea IN header) > 0
           OR position($1::bytea IN nonce) > 0`,
      [Buffer.from(SECRET, 'utf8')]
    );
    assert.equal(rows[0].n, 0);

    // And in a full text dump of the whole database.
    const dump = await pool.query(
      `SELECT string_agg(t::text, '') AS all_rows FROM (
         SELECT row_to_json(m)::text AS t FROM messages m
         UNION ALL SELECT row_to_json(u)::text FROM users u) x`
    );
    assert.ok(!dump.rows[0].all_rows.includes(SECRET));
  });
});

// ===========================================================================
describe('database constraints (defense in depth)', { skip }, () => {
  const k = (n) => crypto.randomBytes(n);

  test('wrong key size -> check_violation (23514)', async () => {
    const code = await pgCode(pool.query(
      `INSERT INTO users (username, sign_pub, x25519_pub, kem_pub, bundle_sig) VALUES ($1,$2,$3,$4,$5)`,
      [uniqueName('c'), k(31), k(32), k(1184), k(64)]
    ));
    assert.equal(code, '23514');
  });

  test('uppercase username -> check_violation (23514)', async () => {
    const code = await pgCode(pool.query(
      `INSERT INTO users (username, sign_pub, x25519_pub, kem_pub, bundle_sig) VALUES ($1,$2,$3,$4,$5)`,
      ['Mallory', k(32), k(32), k(1184), k(64)]
    ));
    assert.equal(code, '23514');
  });

  test('same (session, sender, epoch, counter) twice -> unique_violation (23505)', async () => {
    const ins = (uid1, uid2, sid) => pool.query(
      `INSERT INTO messages (sender_id, receiver_id, session_id, epoch, counter, header, nonce, ciphertext)
       VALUES ($1, $2, $3, 0, 0, $4, $5, $6)`,
      [uid1, uid2, sid, k(8), k(24), k(32)]
    );
    const { rows } = await pool.query('SELECT id FROM users ORDER BY id LIMIT 2');
    const sid = crypto.randomUUID();
    await ins(rows[0].id, rows[1].id, sid);
    assert.equal(await pgCode(ins(rows[0].id, rows[1].id, sid)), '23505');
  });
});

// ===========================================================================
// Run with TEST_APP_DATABASE_URL = same test database, but as the app_ecc role.
const skipRole = skip || (!process.env.TEST_APP_DATABASE_URL && 'TEST_APP_DATABASE_URL not set');

describe('least privilege of the app role', { skip: skipRole }, () => {
  let app;
  before(async () => {
    if (skipRole) return;
    app = new pg.Client({ connectionString: process.env.TEST_APP_DATABASE_URL });
    await app.connect();
  });
  after(async () => { if (app) await app.end(); });

  test('can read the tables it needs', async () => {
    await app.query('SELECT count(*) FROM users');
    await app.query('SELECT count(*) FROM messages');
  });

  test("can't DROP or TRUNCATE (42501 insufficient_privilege)", async () => {
    assert.equal(await pgCode(app.query('DROP TABLE messages')), '42501');
    assert.equal(await pgCode(app.query('TRUNCATE users CASCADE')), '42501');
  });

  test("can't modify a stored ciphertext or a nonce's expiry", async () => {
    assert.equal(await pgCode(app.query(`UPDATE messages SET ciphertext = '\\x00'`)), '42501');
    assert.equal(await pgCode(app.query(`UPDATE auth_challenges SET expires_at = now() + interval '1 year'`)), '42501');
  });

  // ADDED: column-limited UPDATE on users (visibility, recovery), nothing else.
  // email became updatable with PUT /auth/email (see db/migrations/003_email_update_grant.sql).
  test('can update is_public and email, but never username or created_at', async () => {
    await app.query('UPDATE users SET is_public = is_public WHERE false');
    await app.query('UPDATE users SET email = email WHERE false');
    assert.equal(await pgCode(app.query('UPDATE users SET username = username WHERE false')), '42501');
    assert.equal(await pgCode(app.query('UPDATE users SET created_at = created_at WHERE false')), '42501');
  });

  test("can't create tables", async () => {
    assert.equal(await pgCode(app.query('CREATE TABLE evil (x int)')), '42501');
  });
});
