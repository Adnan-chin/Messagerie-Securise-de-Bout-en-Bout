// test/integration/email.test.js
// -----------------------------------------------------------------------------
// Recovery e-mail, end to end through the real HTTP routes and PostgreSQL.
// Mails are captured by a test sender (lib/mailer.js setMailSender): no SMTP.
// SKIPPED unless TEST_DATABASE_URL is set (see test/README.md).
//
//   * registration with / without an address, invalid address
//   * an SMTP failure is REPORTED (it used to be swallowed) and does not lock
//     the resend behind the 60 s cooldown
//   * PUT /auth/email: needs a fresh signature of the identity key, bound to the
//     address; set, change, remove; old codes and old address are invalidated
//   * the whole recovery flow with the new address
// -----------------------------------------------------------------------------
import { describe, test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519.js';
import pool from '../../db/db.js';
import { setMailSender } from '../../lib/mailer.js';
import {
  hasDb, startServer, post, get, makeIdentity, signChallenge, login, uniqueName,
} from '../helpers.js';

const skip = !hasDb() && 'TEST_DATABASE_URL not set';
let srv;
let outbox;            // captured mails
let failMail = false;  // simulate an SMTP outage

before(async () => { if (!skip) srv = await startServer(); });
after(async () => { setMailSender(null); if (srv) await srv.close(); await pool.end(); });
beforeEach(() => {
  outbox = [];
  failMail = false;
  setMailSender(async (m) => {
    if (failMail) throw Object.assign(new Error('smtp down'), { code: 'ETIMEDOUT' });
    outbox.push(m);
  });
});

const codeFrom = (mail) => mail.text.match(/\b([A-Z0-9]{3}-[A-Z0-9]{3})\b/)[1];
const lastMailTo = (addr) => [...outbox].reverse().find((m) => m.to === addr);

async function put(path, body, token) {
  const res = await fetch(srv.base + path, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}

/** "email-v1" || nonce || username || 0x00 || email, as routes/auth.js expects. */
function signEmail(identity, nonceB64, email, { context = 'email-v1' } = {}) {
  const msg = Buffer.concat([
    Buffer.from(context), Buffer.from(nonceB64, 'base64'), Buffer.from(identity.username),
    Buffer.from([0]), Buffer.from(email ?? ''),
  ]);
  return Buffer.from(ed25519.sign(msg, identity.signPriv)).toString('base64');
}

/**
 * Full authenticated change: fresh challenge, signature, PUT. Like the real
 * client (normalizeEmailInput), the signature covers the NORMALISED address
 * (trimmed, lowercase): that is what the server compares and what it stores.
 */
async function changeEmail(identity, token, email, opts = {}) {
  const ch = await post(srv.base, '/auth/challenge', { username: identity.username });
  const normalised = email === null ? null : email.trim().toLowerCase();
  return put('/auth/email', {
    email, nonce: ch.body.nonce, signature: signEmail(identity, ch.body.nonce, normalised, opts),
  }, token);
}

async function newAccount(prefix, email) {
  const id = makeIdentity(uniqueName(prefix));
  const reg = await post(srv.base, '/auth/register', { ...id.bundle, ...(email ? { email } : {}) });
  const token = await login(srv.base, id, { register: false });
  return { id, reg, token };
}

describe('registration with a recovery e-mail', { skip }, () => {
  test('address given -> code mailed, then confirmed after login', async () => {
    const { reg, token } = await newAccount('em1', 'Alice.Test@Example.com');
    assert.equal(reg.status, 201);
    assert.equal(reg.body.email_verification, 'sent');
    assert.equal(outbox.length, 1);
    assert.equal(outbox[0].to, 'alice.test@example.com');           // normalised

    assert.deepEqual((await get(srv.base, '/auth/email', token)).body,
      { has_email: true, email_verified: false, email_masked: 'a***t@example.com' });

    const code = codeFrom(outbox[0]);
    assert.equal((await post(srv.base, '/auth/email/confirm', { code: 'AAA-111' }, token)).status, 401);
    const ok = await post(srv.base, '/auth/email/confirm', { code }, token);
    assert.equal(ok.status, 200);
    assert.equal((await get(srv.base, '/auth/email', token)).body.email_verified, true);
  });

  test('no address -> optional, nothing mailed', async () => {
    const { reg, token } = await newAccount('em2');
    assert.equal(reg.status, 201);
    assert.equal(reg.body.email_verification, 'none');
    assert.equal(outbox.length, 0);
    assert.equal((await get(srv.base, '/auth/email', token)).body.has_email, false);
  });

  test('invalid address -> 400 and the account is NOT created', async () => {
    const id = makeIdentity(uniqueName('em3'));
    for (const email of ['nope', 'a@b', 'a@b.com\r\nBcc: x@y.z', 42]) {
      assert.equal((await post(srv.base, '/auth/register', { ...id.bundle, email })).status, 400, String(email));
    }
    assert.equal((await post(srv.base, '/auth/register', { ...id.bundle, email: null })).status, 201);   // null = none
  });

  test('SMTP down: the failure is reported, the account exists, resend works at once', async () => {
    failMail = true;
    const { reg, token } = await newAccount('em4', 'down@example.com');
    assert.equal(reg.status, 201);
    assert.equal(reg.body.email_verification, 'failed');           // used to say "sent"
    assert.equal(outbox.length, 0);

    // Still down: 503, not a cooldown 429, not a 500.
    const r1 = await post(srv.base, '/auth/email/resend', {}, token);
    assert.equal(r1.status, 503);
    assert.equal(r1.body.error, 'mail_unavailable');

    // Back up: the code was discarded on failure, so no 60 s wait.
    failMail = false;
    const r2 = await post(srv.base, '/auth/email/resend', {}, token);
    assert.equal(r2.status, 202);
    assert.equal(outbox.length, 1);
    assert.equal((await post(srv.base, '/auth/email/confirm', { code: codeFrom(outbox[0]) }, token)).status, 200);
  });

  test('resend right after a successful send is rate-limited by the 60 s cooldown', async () => {
    const { token } = await newAccount('em5', 'cool@example.com');
    const r = await post(srv.base, '/auth/email/resend', {}, token);
    assert.equal(r.status, 429);
    assert.equal(r.body.error, 'cooldown');
    assert.equal(outbox.length, 1);
  });
});

describe('PUT /auth/email (set / change / remove after login)', { skip }, () => {
  test('set on an account that has none, then confirm', async () => {
    const { id, token } = await newAccount('pu1');
    const r = await changeEmail(id, token, 'Late@Example.com');
    assert.equal(r.status, 200);
    assert.deepEqual(r.body, {
      has_email: true, email_verified: false, email_masked: 'l***e@example.com', email_verification: 'sent',
    });
    assert.equal(outbox.length, 1);
    assert.equal(outbox[0].to, 'late@example.com');
    assert.equal((await post(srv.base, '/auth/email/confirm', { code: codeFrom(outbox[0]) }, token)).status, 200);
    assert.equal((await get(srv.base, '/auth/email', token)).body.email_verified, true);
  });

  test('the access token alone is NOT enough: a key proof is required', async () => {
    const { id, token } = await newAccount('pu2');
    assert.equal((await put('/auth/email', { email: 'thief@example.com' }, token)).status, 400);
    assert.equal((await put('/auth/email', { email: 'thief@example.com', nonce: 'AAAA', signature: 'AAAA' }, token)).status, 400);
    assert.equal((await put('/auth/email', { email: 'thief@example.com' })).status, 401);   // no token at all

    // Signature by ANOTHER key (stolen token, attacker's own key) -> 401.
    const attacker = makeIdentity(id.username);
    const ch = await post(srv.base, '/auth/challenge', { username: id.username });
    const forged = await put('/auth/email', {
      email: 'thief@example.com', nonce: ch.body.nonce,
      signature: signEmail(attacker, ch.body.nonce, 'thief@example.com'),
    }, token);
    assert.equal(forged.status, 401);
    assert.equal((await get(srv.base, '/auth/email', token)).body.has_email, false);
    assert.equal(outbox.length, 0);
  });

  test('the proof is bound to the address, to its context and to one use', async () => {
    const { id, token } = await newAccount('pu3');

    // Signed for address A, sent for address B.
    let ch = await post(srv.base, '/auth/challenge', { username: id.username });
    let r = await put('/auth/email', {
      email: 'b@example.com', nonce: ch.body.nonce, signature: signEmail(id, ch.body.nonce, 'a@example.com'),
    }, token);
    assert.equal(r.status, 401);

    // A LOGIN signature ("auth-v1" || nonce || username) cannot be replayed here.
    ch = await post(srv.base, '/auth/challenge', { username: id.username });
    r = await put('/auth/email', {
      email: 'a@example.com', nonce: ch.body.nonce, signature: signChallenge(id, ch.body.nonce),
    }, token);
    assert.equal(r.status, 401);

    // Valid once, then the nonce is burned.
    ch = await post(srv.base, '/auth/challenge', { username: id.username });
    const body = { email: 'a@example.com', nonce: ch.body.nonce, signature: signEmail(id, ch.body.nonce, 'a@example.com') };
    assert.equal((await put('/auth/email', body, token)).status, 200);
    const replay = await put('/auth/email', body, token);
    assert.equal(replay.status, 401);
    assert.equal(replay.body.error, 'invalid_challenge');

    // A challenge issued for another username is useless.
    const other = makeIdentity(uniqueName('pu3o'));
    await post(srv.base, '/auth/register', other.bundle);
    const chOther = await post(srv.base, '/auth/challenge', { username: other.username });
    r = await put('/auth/email', {
      email: 'c@example.com', nonce: chOther.body.nonce, signature: signEmail(id, chOther.body.nonce, 'c@example.com'),
    }, token);
    assert.equal(r.status, 401);
  });

  test('invalid address -> 400 (the challenge is not consumed by a validation error)', async () => {
    const { id, token } = await newAccount('pu4');
    for (const email of ['nope', 'a@b', 'x@y.com\nBcc: z@z.zz', undefined, '', 5]) {
      const ch = await post(srv.base, '/auth/challenge', { username: id.username });
      const r = await put('/auth/email', {
        email, nonce: ch.body.nonce, signature: signEmail(id, ch.body.nonce, String(email ?? '')),
      }, token);
      assert.equal(r.status, 400, JSON.stringify(email));
    }
  });

  test('change a VERIFIED address: new one starts unverified, old code and old recovery are dead, old address is warned', async () => {
    const { id, token } = await newAccount('pu5', 'old@example.com');
    await post(srv.base, '/auth/email/confirm', { code: codeFrom(outbox[0]) }, token);
    assert.equal((await get(srv.base, '/auth/email', token)).body.email_verified, true);

    // A recovery code is pending on the OLD address...
    await post(srv.base, '/auth/recovery/start', { username: id.username, email: 'old@example.com' });
    await new Promise((r) => setTimeout(r, 200));
    const oldRecovery = codeFrom(lastMailTo('old@example.com'));

    outbox.length = 0;
    const r = await changeEmail(id, token, 'new@example.com');
    assert.equal(r.status, 200);
    assert.equal(r.body.email_verified, false);
    assert.equal(r.body.email_verification, 'sent');

    // ...and cannot be used any more (and recovery is closed until the new address is confirmed).
    const newKeys = makeIdentity(id.username);
    const attempt = await post(srv.base, '/auth/recovery/complete', { username: id.username, code: oldRecovery.replace('-', ''), ...newKeys.bundle });
    assert.equal(attempt.status, 401);

    await new Promise((res) => setTimeout(res, 200));               // old-address notice is sent in the background
    const toNew = outbox.find((m) => m.to === 'new@example.com');
    const toOld = outbox.find((m) => m.to === 'old@example.com');
    assert.ok(toNew && /confirmation code/.test(toNew.text));
    assert.ok(toOld && /recovery email was changed/i.test(toOld.subject));
    assert.ok(!toOld.text.includes(codeFrom(toNew)));                // the new code never goes to the old address

    // Recovery by the OLD address no longer sends anything.
    outbox.length = 0;
    await post(srv.base, '/auth/recovery/start', { username: id.username, email: 'old@example.com' });
    await post(srv.base, '/auth/recovery/start', { username: id.username, email: 'new@example.com' });   // not verified yet
    await new Promise((res) => setTimeout(res, 200));
    assert.equal(outbox.length, 0);
  });

  test('same address again: nothing changes and no new mail when it is already verified', async () => {
    const { id, token } = await newAccount('pu6', 'same@example.com');
    await post(srv.base, '/auth/email/confirm', { code: codeFrom(outbox[0]) }, token);
    outbox.length = 0;
    const r = await changeEmail(id, token, 'SAME@example.com');
    assert.equal(r.status, 200);
    assert.equal(r.body.email_verified, true);
    assert.equal(r.body.email_verification, 'none');
    assert.equal(outbox.length, 0);
  });

  test('remove the address: recovery by e-mail is closed, the old address is warned', async () => {
    const { id, token } = await newAccount('pu7', 'bye@example.com');
    await post(srv.base, '/auth/email/confirm', { code: codeFrom(outbox[0]) }, token);
    outbox.length = 0;
    const r = await changeEmail(id, token, null);
    assert.equal(r.status, 200);
    assert.deepEqual(r.body, { has_email: false, email_verified: false, email_masked: null, email_verification: 'none' });
    assert.deepEqual((await get(srv.base, '/auth/email', token)).body, { has_email: false, email_verified: false, email_masked: null });

    await post(srv.base, '/auth/recovery/start', { username: id.username, email: 'bye@example.com' });
    await new Promise((res) => setTimeout(res, 200));
    assert.equal(outbox.filter((m) => /recovery code/.test(m.subject)).length, 0);
    assert.ok(outbox.some((m) => m.to === 'bye@example.com' && /removed/.test(m.text)));
  });

  test('SMTP down while changing: the change is saved, the failure reported, resend works', async () => {
    const { id, token } = await newAccount('pu8');
    failMail = true;
    const r = await changeEmail(id, token, 'later@example.com');
    assert.equal(r.status, 200);
    assert.equal(r.body.email_verification, 'failed');
    assert.equal((await get(srv.base, '/auth/email', token)).body.has_email, true);
    failMail = false;
    assert.equal((await post(srv.base, '/auth/email/resend', {}, token)).status, 202);
    assert.equal(outbox.length, 1);
  });
});

describe('recovery by e-mail, end to end, with an address added after login', { skip }, () => {
  test('lost key -> code -> NEW keys -> login with the new key; old key and old sessions are dead', async () => {
    const { id, token } = await newAccount('rc1');
    await changeEmail(id, token, 'owner@example.com');
    assert.equal((await post(srv.base, '/auth/email/confirm', { code: codeFrom(outbox[0]) }, token)).status, 200);

    outbox.length = 0;
    const start = await post(srv.base, '/auth/recovery/start', { username: id.username, email: 'owner@example.com' });
    assert.equal(start.status, 202);
    await new Promise((res) => setTimeout(res, 200));
    const code = codeFrom(lastMailTo('owner@example.com'));

    const fresh = makeIdentity(id.username);
    const done = await post(srv.base, '/auth/recovery/complete', { username: id.username, code, ...fresh.bundle });
    assert.equal(done.status, 200);
    assert.equal(done.body.recovered, true);

    // The code is single-use.
    assert.equal((await post(srv.base, '/auth/recovery/complete', { username: id.username, code, ...fresh.bundle })).status, 401);

    // Login works with the NEW key only.
    assert.ok(await login(srv.base, fresh, { register: false }));
    await assert.rejects(login(srv.base, id, { register: false }), /login failed: 401/);

    // key_version went up (contacts are warned).
    const other = await newAccount('rc1b');
    const keys = await get(srv.base, `/users/${id.username}/keys`, other.token);
    assert.equal(keys.body.key_version, 2);
  });

  test('a wrong code burns after 5 attempts; the right one no longer works', async () => {
    const { id, token } = await newAccount('rc2');
    await changeEmail(id, token, 'five@example.com');
    await post(srv.base, '/auth/email/confirm', { code: codeFrom(outbox[0]) }, token);
    outbox.length = 0;
    await post(srv.base, '/auth/recovery/start', { username: id.username, email: 'five@example.com' });
    await new Promise((res) => setTimeout(res, 200));
    const good = codeFrom(lastMailTo('five@example.com')).replace('-', '');
    const wrong = good === 'AAA111' ? 'BBB222' : 'AAA111';
    const fresh = makeIdentity(id.username);
    for (let i = 0; i < 5; i += 1) {
      assert.equal((await post(srv.base, '/auth/recovery/complete', { username: id.username, code: wrong, ...fresh.bundle })).status, 401);
    }
    assert.equal((await post(srv.base, '/auth/recovery/complete', { username: id.username, code: good, ...fresh.bundle })).status, 401);
  });
});
