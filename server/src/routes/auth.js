// routes/auth.js  (mounted under /auth)
// -----------------------------------------------------------------------------
// Step 2 of the guide: password-less login with Ed25519 challenge-response.
//
//   POST /auth/register           store the public key bundle (+ is_public, email)
//   POST /auth/challenge          issue a single-use 32-byte nonce, valid 60 s
//   POST /auth/verify             check Ed25519(nonce), issue access + refresh tokens
//   POST /auth/refresh            rotate the refresh cookie, issue a new access token
//   POST /auth/logout             revoke this device's refresh family
//   POST /auth/logout-all         revoke every refresh token of the user
//   GET  /auth/me                 check that the access token works
//   POST /auth/email/confirm      confirm the recovery email with its OTP   (auth)
//   POST /auth/email/resend       resend the email-confirmation OTP        (auth)
//   GET  /auth/email              masked recovery email + verified flag    (auth)
//   PUT  /auth/email              set / change / remove the recovery email (auth + key proof)
//   POST /auth/recovery/start     email a recovery OTP to a verified address
//   POST /auth/recovery/complete  OTP + NEW key bundle -> keys replaced
//
// The server never sees a private key or a password: it only stores PUBLIC
// keys and verifies signatures. "Recovery" therefore cannot give back a lost
// private key: it lets the owner of the verified email bind a NEW key bundle
// to the username. key_version is bumped so contacts' clients can warn.
//
// Errors never return err.message / err.code to the client: a Postgres error
// can reveal table names, constraints or the SQL itself. Details go to the
// server log only.
// -----------------------------------------------------------------------------
import express from 'express';
import cookieParser from 'cookie-parser';
import crypto from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519.js';
import pool from '../db/db.js';
import { limiter } from '../middleware/rate_limiter.js';
import { isValidUsername, decodeB64, normalizeEmail, maskEmail } from '../lib/validation.js';
import {
  issueTokens, issue_pq_jwt, rotateRefreshToken, revokeRefreshFamily,
  revokeAllRefreshTokens, purgeExpiredRefreshTokens,
  setRefreshCookie, clearRefreshCookie, requireAuth, REFRESH_COOKIE,
} from '../middleware/jwt.js';
import {
  issueOtp, consumeOtp, discardOtps, normalizeOtp, formatOtp, purgeExpiredOtps, OTP_TTL_S,
} from '../lib/otp.js';
import { sendMail } from '../lib/mailer.js';

const router = express.Router();

// ---------- Router middleware ----------
// JSON only: no urlencoded parser, so a plain cross-site HTML form can't post
// here. 16 KB is plenty: the largest body (register) is ~1.7 KB of base64.
router.use(express.json({ limit: '16kb' }));
router.use(cookieParser());                    // reads the httpOnly refresh cookie

// Auth responses carry tokens: browsers and proxies must never cache them.
router.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});

// ---------- Config ----------
const NONCE_TTL_MS = 60 * 1000;                // 60 s (guide §2.1), in every environment
const KEM_PUB_LEN = 1184;                      // ML-KEM-768 encapsulation key
const AUTH_CONTEXT = Buffer.from('auth-v1');   // domain separation for login signatures
const EMAIL_CONTEXT = Buffer.from('email-v1'); // domain separation for recovery-email changes
const MAIL_DEADLINE_MS = 8_000;                // how long a request waits for the SMTP server
const CLEANUP_INTERVAL_MS = 60 * 1000;         // purge expired challenges every minute

// Used when the username doesn't exist, so /verify runs one Ed25519
// verification either way and its timing doesn't reveal who is registered.
const DUMMY_SIGN_PUB = ed25519.getPublicKey(crypto.randomBytes(32));

// ---------- Rate limits (per IP) ----------
const registerLimit         = limiter(5, 60 * 60 * 1000, { name: 'register' });   //  5 accounts / hour
const challengeLimit        = limiter(10, 60 * 1000, { name: 'challenge' });       // 10 / minute (guide §2.3)
const verifyLimit           = limiter(20, 15 * 60 * 1000, { name: 'verify' });  // 20 / 15 min
const refreshLimit          = limiter(60, 15 * 60 * 1000, { name: 'refresh' });  // 60 / 15 min
const emailLimit            = limiter(10, 15 * 60 * 1000, { name: 'email' });  // 10 / 15 min
const recoveryStartLimit    = limiter(3, 60 * 60 * 1000, { name: 'recovery-start' });   //  3 / hour
const recoveryCompleteLimit = limiter(10, 15 * 60 * 1000, { name: 'recovery-complete' });  // 10 / 15 min
const emailChangeLimit      = limiter(5, 60 * 60 * 1000, {  //  5 changes / hour, per USER
  name: 'email-change',
  keyGenerator: (req) => `user:${req.userId}`,
});

// ---------- Signed bundle (labelled, bound to the username AND to the signing key itself) ----
// The client MUST sign exactly this byte string, or registration fails.
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const part = (buf) => Buffer.concat([u32(buf.length), buf]);
const bundleMessage = (username, signPub, xPub, kemPub) => Buffer.concat([
  part(Buffer.from('bundle-v2', 'utf8')),
  part(Buffer.from(username, 'utf8')),
  part(signPub), part(xPub), part(kemPub),
]);

// ---------- Helpers ----------
const badInput = (res, message) =>
  res.status(400).json({ error: 'invalid_input', message });

const unauthorized = (res) =>
  res.status(401).json({ error: 'unauthorized', message: 'authentication failed' });

const invalidCode = (res) =>
  res.status(401).json({ error: 'invalid_code', message: 'code invalid, used or expired' });

// Generic 500: the real error is logged, never sent (see header comment).
function serverError(res, where, err) {
  console.error(`${where} failed:`, err);
  return res.status(500).json({ error: 'server_error' });
}

/** Decode + check a full key bundle; throws with a field-specific message. */
function decodeBundle(username, body) {
  const signPub   = decodeB64(body.sign_pub,   'sign_pub',   { exact: 32 });
  const xPub      = decodeB64(body.x25519_pub, 'x25519_pub', { exact: 32 });
  const kemPub    = decodeB64(body.kem_pub,    'kem_pub',    { exact: KEM_PUB_LEN });
  const bundleSig = decodeB64(body.bundle_sig, 'bundle_sig', { exact: 64 });
  return { signPub, xPub, kemPub, bundleSig };
}

/** The bundle must be signed by the identity key it comes with. */
function bundleIsValid(username, { signPub, xPub, kemPub, bundleSig }) {
  try {
    return ed25519.verify(bundleSig, bundleMessage(username, signPub, xPub, kemPub), signPub);
  } catch {
    return false;                              // malformed key/signature = invalid
  }
}

async function withTx(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const out = await fn(client);
    await client.query('COMMIT');
    return out;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

// Email work runs after the response is sent: same timing whether or not the
// account / email exists, and an SMTP outage never turns into a 500.
const inBackground = (what, promise) =>
  promise.catch((err) => console.error(`${what} failed:`, err));

/**
 * Issues a confirmation code and mails it. Resolves 'sent' or 'cooldown';
 * REJECTS when the mail could not be sent. In that case the code is deleted so
 * the 60 s cooldown does not block the retry of a code nobody received.
 */
async function sendVerificationCode(userId, email) {
  const code = await issueOtp(pool, userId, 'verify_email');
  if (!code) return 'cooldown';
  try {
    await sendMail({
      to: email,
      subject: 'Confirm your recovery email',
      text: `Your confirmation code is ${formatOtp(code)}.\n`
          + `It expires in ${OTP_TTL_S / 60} minutes.\n`
          + `If you did not create this account, ignore this email.`,
    });
  } catch (err) {
    await discardOtps(pool, userId, 'verify_email').catch(() => {});
    throw err;
  }
  return 'sent';
}

/**
 * Like sendVerificationCode but never rejects and never waits more than
 * MAIL_DEADLINE_MS (the browser gives up after 12 s): 'sent' | 'cooldown' |
 * 'failed' | 'pending' (still being sent when the deadline passed; a late
 * failure is only logged and the code is discarded by sendVerificationCode).
 */
async function sendVerificationCodeBounded(userId, email) {
  const work = sendVerificationCode(userId, email).catch((err) => {
    console.error('confirmation mail failed:', err?.code ?? err?.message);
    return 'failed';
  });
  let timer;
  const deadline = new Promise((resolve) => {
    timer = setTimeout(() => resolve('pending'), MAIL_DEADLINE_MS);
  });
  try { return await Promise.race([work, deadline]); } finally { clearTimeout(timer); }
}

async function sendRecoveryCode(username, expectedEmail = null) {
  const { rows } = await pool.query(
    `SELECT id, email FROM users
      WHERE username = $1 AND email IS NOT NULL AND email_verified`,
    [username]
  );
  const user = rows[0];
  if (!user) return;
  // When the client typed the email, it must be the stored one. Same 202 either
  // way (see /recovery/start): a wrong email reveals nothing, it just sends nothing.
  if (expectedEmail && expectedEmail !== user.email) return;
  const code = await issueOtp(pool, user.id, 'recovery');
  if (!code) return;                           // cooldown
  try {
    await sendMail({
      to: user.email,
      subject: 'Account recovery code',
      text: `Your recovery code for "${username}" is ${formatOtp(code)}.\n`
          + `It expires in ${OTP_TTL_S / 60} minutes.\n`
          + `Using it REPLACES your encryption keys on this account.\n`
          + `If you did not ask for this, ignore this email: nothing changes.`,
    });
  } catch (err) {
    await discardOtps(pool, user.id, 'recovery').catch(() => {});   // let the user retry at once
    throw err;
  }
}

// ---------- POST /auth/register ----------
// Body: { username, sign_pub, x25519_pub, kem_pub, bundle_sig,   (base64)
//         is_public?: boolean (default true), email?: string }
router.post('/register', registerLimit, async (req, res) => {
  const body = req.body ?? {};
  const { username, is_public: isPublic = true, email } = body;

  // 1. Validate and decode every field BEFORE any crypto or SQL.
  let bundle, emailNorm = null;
  try {
    if (!isValidUsername(username)) throw new Error('invalid username');
    bundle = decodeBundle(username, body);
    if (typeof isPublic !== 'boolean') throw new Error('is_public must be a boolean');
    if (email !== undefined && email !== null) {
      emailNorm = normalizeEmail(email);
      if (!emailNorm) throw new Error('invalid email');
    }
  } catch (err) {
    return badInput(res, err.message);
  }

  // 2. Proves the client holds sign_priv and that x25519_pub / kem_pub belong to it.
  if (!bundleIsValid(username, bundle)) return badInput(res, 'bundle_sig invalid');

  // 3. Insert. ON CONFLICT avoids a race between two registrations of the
  //    same name (the UNIQUE constraint decides, not a prior SELECT).
  let userId;
  try {
    const result = await pool.query(
      `INSERT INTO users (username, sign_pub, x25519_pub, kem_pub, bundle_sig, is_public, email)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (username) DO NOTHING
       RETURNING id`,
      [username, bundle.signPub, bundle.xPub, bundle.kemPub, bundle.bundleSig, isPublic, emailNorm]
    );
    if (result.rowCount === 0) {
      return res.status(409).json({ error: 'conflict', message: 'username already registered' });
    }
    userId = result.rows[0].id;
  } catch (err) {
    return serverError(res, 'register', err);
  }

  // FIXED: the answer used to say "sent" even when the SMTP server refused the
  // mail (the error only went to the log). The real outcome is now reported:
  // 'sent' | 'pending' | 'failed' | 'none'. The account exists in every case.
  const emailVerification = emailNorm
    ? await sendVerificationCodeBounded(userId, emailNorm)
    : 'none';
  res.status(201).json({
    username,
    is_public: isPublic,
    email_verification: emailVerification === 'cooldown' ? 'sent' : emailVerification,
  });
});

// ---------- POST /auth/email/confirm ----------
// Body: { code }  (logged-in user confirms the code sent at registration)
router.post('/email/confirm', emailLimit, requireAuth, async (req, res) => {
  const code = normalizeOtp(req.body?.code);
  if (!code) return badInput(res, 'invalid code format');

  try {
    const outcome = await withTx(async (db) => {
      const { rows } = await db.query(
        'SELECT email, email_verified FROM users WHERE id = $1 FOR UPDATE', [req.userId]
      );
      const user = rows[0];
      if (!user?.email) return 'no_email';
      if (user.email_verified) return 'already';
      if (!(await consumeOtp(db, req.userId, 'verify_email', code))) return 'bad_code';
      await db.query('UPDATE users SET email_verified = TRUE WHERE id = $1', [req.userId]);
      return 'ok';
    });

    if (outcome === 'no_email') return badInput(res, 'no email on this account');
    if (outcome === 'bad_code') return invalidCode(res);
    return res.json({ email_verified: true });
  } catch (err) {
    return serverError(res, 'email confirm', err);
  }
});

// ---------- POST /auth/email/resend ----------
router.post('/email/resend', emailLimit, requireAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT email, email_verified FROM users WHERE id = $1', [req.userId]
    );
    const user = rows[0];
    if (!user?.email) return badInput(res, 'no email on this account');
    if (user.email_verified) return res.json({ email_verified: true });

    let sent;
    try {
      sent = await sendVerificationCode(req.userId, user.email);
    } catch (err) {
      // SMTP problem (already explained in the log by lib/mailer.js): tell the
      // client it is NOT a bug of the request, and that retrying makes sense.
      console.error('email resend: mail not sent:', err?.code ?? err?.message);
      return res.status(503).json({ error: 'mail_unavailable', message: 'the email could not be sent, try again later' });
    }
    if (sent === 'cooldown') return res.status(429).json({ error: 'cooldown', message: 'wait before resending' });
    return res.status(202).json({ email_verification: 'sent' });
  } catch (err) {
    return serverError(res, 'email resend', err);
  }
});

// ---------- GET /auth/email ----------
// Lets the logged-in client show "confirm your email" / "email confirmed".
// The address is masked: the full value never needs to leave the server again.
router.get('/email', emailLimit, requireAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT email, email_verified FROM users WHERE id = $1', [req.userId]
    );
    const user = rows[0];
    if (!user?.email) return res.json({ has_email: false, email_verified: false, email_masked: null });
    return res.json({
      has_email: true,
      email_verified: Boolean(user.email_verified),
      email_masked: maskEmail(user.email),
    });
  } catch (err) {
    return serverError(res, 'email status', err);
  }
});

// ---------- PUT /auth/email ----------
// Body: { email: string | null, nonce, signature }   (auth)
// Sets, changes or removes (email = null) the recovery email AFTER login.
//
// Why a signature on top of the access token: the recovery email is the key to
// /auth/recovery/complete, which REPLACES the encryption keys of the account.
// If a stolen 15-minute access token were enough to change it, the thief could
// bind his own address, confirm it and take the identity over. So the client
// must also prove it holds the identity key:
//     signature = Ed25519( "email-v1" || nonce (32) || utf8(username) || 0x00 || utf8(email or "") )
// with a nonce from POST /auth/challenge (single use, 60 s). The address is
// inside the signed bytes, so the proof cannot be reused for another address,
// and the "email-v1" prefix keeps it from being replayed as a login signature.
//
// Effects: the new address starts UNVERIFIED (recovery is impossible until it
// is confirmed), every pending code is deleted (a code mailed to the old
// address cannot confirm the new one), a confirmation code is mailed to the new
// address, and the previous VERIFIED address is told about the change.
router.put('/email', emailLimit, requireAuth, emailChangeLimit, async (req, res) => {
  const body = req.body ?? {};
  let emailNorm = null, nonceBytes, sig;
  try {
    if (body.email !== null) {
      emailNorm = normalizeEmail(body.email);
      if (!emailNorm) throw new Error('invalid email');
    }
    nonceBytes = decodeB64(body.nonce, 'nonce', { exact: 32 });
    sig        = decodeB64(body.signature, 'signature', { exact: 64 });
  } catch (err) {
    return badInput(res, err.message);
  }

  try {
    // 1. Burn the challenge first and commit that, whatever happens next (as /verify).
    const ch = await pool.query(
      `UPDATE auth_challenges SET used = TRUE
        WHERE nonce = $1 AND username = $2 AND used = FALSE AND expires_at > now()
        RETURNING 1`,
      [nonceBytes, req.username]
    );
    if (ch.rowCount !== 1) {
      return res.status(401).json({
        error: 'invalid_challenge',
        message: 'challenge unknown, used or expired: request a new one',
      });
    }

    // 2. Everything else in one transaction, on the locked row.
    const outcome = await withTx(async (db) => {
      const { rows } = await db.query(
        'SELECT username, sign_pub, email, email_verified FROM users WHERE id = $1 FOR UPDATE',
        [req.userId]
      );
      const user = rows[0];
      if (!user) return { status: 'gone' };

      const msg = Buffer.concat([
        EMAIL_CONTEXT, nonceBytes, Buffer.from(user.username, 'utf8'),
        Buffer.from([0]), Buffer.from(emailNorm ?? '', 'utf8'),
      ]);
      let ok = false;
      try { ok = ed25519.verify(sig, msg, new Uint8Array(user.sign_pub)); } catch { ok = false; }
      if (!ok) return { status: 'bad_proof' };

      if (user.email === emailNorm) return { status: 'same', user };    // nothing to change

      await db.query('UPDATE users SET email = $2, email_verified = FALSE WHERE id = $1',
        [req.userId, emailNorm]);
      await discardOtps(db, req.userId);                                // all purposes
      return { status: 'changed', user };
    });

    if (outcome.status === 'gone' || outcome.status === 'bad_proof') return unauthorized(res);

    const { user } = outcome;
    let verification = 'none';
    if (emailNorm) {
      if (outcome.status === 'same' && user.email_verified) {
        verification = 'verified';
      } else {
        verification = await sendVerificationCodeBounded(req.userId, emailNorm);
        if (verification === 'cooldown') verification = 'sent';        // a code is already on its way
      }
    }

    // Warn the previous verified address (best effort): it is the account's recovery channel.
    if (outcome.status === 'changed' && user.email && user.email_verified) {
      inBackground('email change notice', sendMail({
        to: user.email,
        subject: 'Your recovery email was changed',
        text: `The recovery email of "${user.username}" was ${emailNorm ? 'replaced by another address' : 'removed'} `
            + `at ${new Date().toISOString()}.\n`
            + `This address can no longer be used to recover the account. If this was not you, `
            + `log in and check your account settings now.`,
      }));
    }

    return res.json({
      has_email: Boolean(emailNorm),
      email_verified: verification === 'verified',
      email_masked: emailNorm ? maskEmail(emailNorm) : null,
      email_verification: verification === 'verified' ? 'none' : verification,
    });
  } catch (err) {
    return serverError(res, 'email change', err);
  }
});

// ---------- POST /auth/recovery/start ----------
// Body: { username, email? }. Always 202: never reveals whether the account
// exists, has a verified email, or whether the typed email matches. The code
// goes only to the email stored in the DB.
router.post('/recovery/start', recoveryStartLimit, (req, res) => {
  const { username, email } = req.body ?? {};
  if (!isValidUsername(username)) return badInput(res, 'invalid username');
  let expectedEmail = null;
  if (email !== undefined && email !== null && email !== '') {
    expectedEmail = normalizeEmail(email);
    if (!expectedEmail) return badInput(res, 'invalid email');
  }

  res.status(202).json({
    message: 'if this account has a verified email, a code was sent to it',
    expires_in: OTP_TTL_S,
  });
  inBackground('recovery start', sendRecoveryCode(username, expectedEmail));
});

// ---------- POST /auth/recovery/complete ----------
// Body: { username, code, sign_pub, x25519_pub, kem_pub, bundle_sig }
// The client generated a NEW key bundle locally and signed it as in /register.
// On success: keys replaced, key_version + 1, all sessions revoked, pending
// login challenges burned, notification email sent. The client then logs in
// normally with /challenge + /verify using the new identity key.
router.post('/recovery/complete', recoveryCompleteLimit, async (req, res) => {
  const body = req.body ?? {};
  const { username } = body;

  let bundle, code;
  try {
    if (!isValidUsername(username)) throw new Error('invalid username');
    code = normalizeOtp(body.code);
    if (!code) throw new Error('invalid code format');
    bundle = decodeBundle(username, body);
  } catch (err) {
    return badInput(res, err.message);
  }
  if (!bundleIsValid(username, bundle)) return badInput(res, 'bundle_sig invalid');

  try {
    // Failed attempts are COMMITTED (consumeOtp counts them), hence no throw.
    const user = await withTx(async (db) => {
      const { rows } = await db.query(
        `SELECT id, email FROM users
          WHERE username = $1 AND email IS NOT NULL AND email_verified
          FOR UPDATE`,
        [username]
      );
      const u = rows[0];
      if (!u) return null;
      if (!(await consumeOtp(db, u.id, 'recovery', code))) return null;

      await db.query(
        `UPDATE users
            SET sign_pub = $2, x25519_pub = $3, kem_pub = $4, bundle_sig = $5,
                key_version = key_version + 1, keys_updated_at = now()
          WHERE id = $1`,
        [u.id, bundle.signPub, bundle.xPub, bundle.kemPub, bundle.bundleSig]
      );
      await db.query(
        'UPDATE auth_challenges SET used = TRUE WHERE username = $1 AND used = FALSE',
        [username]
      );
      return u;
    });

    if (!user) return invalidCode(res);

    // Old devices lose their refresh tokens. Access tokens already issued stay
    // valid until they expire (15 min max), as with /logout-all.
    await revokeAllRefreshTokens(user.id);
    clearRefreshCookie(res);

    res.json({ username, recovered: true });
    inBackground('recovery notice', sendMail({
      to: user.email,
      subject: 'Your encryption keys were replaced',
      text: `The keys of "${username}" were replaced at ${new Date().toISOString()}.\n`
          + `All other sessions were signed out. If this was not you, contact support now.`,
    }));
  } catch (err) {
    return serverError(res, 'recovery complete', err);
  }
});

// ---------- POST /auth/challenge ----------
// Body: { username }  ->  { nonce (base64, 32 bytes), expires_in: 60, username }
// Issued even for unknown usernames, so this endpoint doesn't reveal who exists.
// The rate limit is what stops someone from filling auth_challenges.
router.post('/challenge', challengeLimit, async (req, res) => {
  const { username } = req.body ?? {};
  if (!isValidUsername(username)) return badInput(res, 'invalid username');

  const nonce = crypto.randomBytes(32);        // CSPRNG, 256 bits
  try {
    await pool.query(
      `INSERT INTO auth_challenges (nonce, username, expires_at)
       VALUES ($1, $2, now() + make_interval(secs => $3))`,
      [nonce, username, NONCE_TTL_MS / 1000]
    );
  } catch (err) {
    return serverError(res, 'challenge', err);
  }

  return res.json({
    nonce: nonce.toString('base64'),
    expires_in: NONCE_TTL_MS / 1000,
    username,
  });
});

// ---------- POST /auth/verify ----------
// Body: { username, nonce, signature }, where
//   signature = Ed25519( "auth-v1" || nonce (32 bytes) || utf8(username) )
// The username is inside the signed message, so a signature for "alice"
// can't be replayed as a login for another account.
router.post('/verify', verifyLimit, async (req, res) => {
  const { username, nonce, signature } = req.body ?? {};

  let nonceBytes, sig;
  try {
    if (!isValidUsername(username)) throw new Error('invalid username');
    nonceBytes = decodeB64(nonce, 'nonce', { exact: 32 });
    sig        = decodeB64(signature, 'signature', { exact: 64 });
  } catch (err) {
    return badInput(res, err.message);
  }

  try {
    // 1. Consume the challenge atomically, in ONE statement. Two parallel
    //    /verify with the same nonce: only one UPDATE matches used = FALSE.
    //    The nonce is burned even if the signature below is wrong (anti-replay).
    const ch = await pool.query(
      `UPDATE auth_challenges SET used = TRUE
        WHERE nonce = $1 AND username = $2 AND used = FALSE AND expires_at > now()
        RETURNING 1`,
      [nonceBytes, username]
    );
    if (ch.rowCount !== 1) {
      return res.status(401).json({
        error: 'invalid_challenge',
        message: 'challenge unknown, used or expired: request a new one',
      });
    }

    // 2. Verify the signature. Same work whether or not the user exists.
    const { rows } = await pool.query(
      'SELECT id, sign_pub FROM users WHERE username = $1', [username]
    );
    const user = rows[0];
    const msg = Buffer.concat([AUTH_CONTEXT, nonceBytes, Buffer.from(username, 'utf8')]);

    let ok = false;
    try {
      ok = ed25519.verify(sig, msg, user ? new Uint8Array(user.sign_pub) : DUMMY_SIGN_PUB);
    } catch {
      ok = false;
    }
    if (!user || !ok) return unauthorized(res);

    // 3. Start a refresh family (httpOnly cookie) and return a 15-min access token.
    return res.json({ token: await issueTokens(res, user.id, username) });
  } catch (err) {
    return serverError(res, 'verify', err);
  }
});

// ---------- POST /auth/refresh ----------
// Reads the refresh cookie, rotates it, returns a new access token.
router.post('/refresh', refreshLimit, async (req, res) => {
  try {
    const result = await rotateRefreshToken(req.cookies?.[REFRESH_COOKIE]);

    if (result?.retry) {
      // Another tab just rotated this token. Leave the cookie alone: the
      // browser will hold the new one once that request completes.
      return res.status(409).json({ error: 'refresh_in_progress', message: 'retry shortly' });
    }
    if (!result) {
      clearRefreshCookie(res);
      return res.status(401).json({ error: 'unauthorized', message: 'login again' });
    }

    setRefreshCookie(res, result.refreshToken, result.expiresAt);
    return res.json({ token: issue_pq_jwt(result.userId, result.username) });
  } catch (err) {
    return serverError(res, 'refresh', err);
  }
});

// ---------- POST /auth/logout ----------
// Always answers 204 (even with no cookie) so logout can't fail on the client.
router.post('/logout', async (req, res) => {
  try {
    await revokeRefreshFamily(req.cookies?.[REFRESH_COOKIE]);
  } catch (err) {
    console.error('logout failed:', err);
  }
  clearRefreshCookie(res);
  return res.status(204).end();
});

// ---------- POST /auth/logout-all ----------
// Note: access tokens already issued stay valid until they expire (15 min max):
// they are stateless. Only refresh tokens are revoked here.
router.post('/logout-all', requireAuth, async (req, res) => {
  try {
    await revokeAllRefreshTokens(req.userId);
  } catch (err) {
    return serverError(res, 'logout-all', err);
  }
  clearRefreshCookie(res);
  return res.status(204).end();
});

// ---------- GET /auth/me ----------
router.get('/me', requireAuth, (req, res) => {
  return res.json({ userId: req.userId, username: req.username });
});

// ---------- Periodic cleanup ----------
// Expired challenges / OTPs are useless; deleting them keeps the tables small.
// unref(): the timer never keeps the process alive during shutdown or tests.
export async function purgeExpiredChallenges() {
  await pool.query('DELETE FROM auth_challenges WHERE expires_at < now()');
}

setInterval(async () => {
  try {
    await purgeExpiredChallenges();
    await purgeExpiredRefreshTokens();
    await purgeExpiredOtps(pool);
  } catch (err) {
    console.error('auth cleanup failed:', err.message);
  }
}, CLEANUP_INTERVAL_MS).unref();

export default router;