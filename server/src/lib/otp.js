// lib/otp.js
// -----------------------------------------------------------------------------
// Email one-time codes: 3 letters + 3 digits, shuffled (e.g. "K7M4P2").
//
//   * Letters exclude I and O (confusable with 1 and 0): 24 letters.
//     Space = C(6,3) * 24^3 * 10^3 ≈ 276 million codes.
//   * Only HMAC-SHA256(OTP_PEPPER, purpose || user_id || code) is stored, so a
//     database leak alone does not let anyone brute-force pending codes.
//   * 10-minute TTL, 5 wrong attempts burn the code, 60 s resend cooldown.
// -----------------------------------------------------------------------------
import crypto from 'node:crypto';

export const OTP_TTL_S = 10 * 60;
export const OTP_MAX_ATTEMPTS = 5;
export const OTP_RESEND_COOLDOWN_S = 60;

const LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZ';   // no I, no O
const DIGITS = '0123456789';
const PURPOSES = new Set(['verify_email', 'recovery']);

const PEPPER = process.env.OTP_PEPPER;
if (!PEPPER || PEPPER.length < 32) {
  throw new Error('OTP_PEPPER must be set (at least 32 random characters)');
}

const pick = (alphabet) => alphabet[crypto.randomInt(alphabet.length)];

/** 3 random letters + 3 random digits, positions shuffled with a CSPRNG. */
export function generateOtp() {
  const chars = [
    pick(LETTERS), pick(LETTERS), pick(LETTERS),
    pick(DIGITS), pick(DIGITS), pick(DIGITS),
  ];
  for (let i = chars.length - 1; i > 0; i--) {          // Fisher–Yates
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

/** "k7m-4p2" -> "K7M4P2"; returns null if it can't be a valid code. */
export function normalizeOtp(input) {
  if (typeof input !== 'string' || input.length > 16) return null;
  const s = input.toUpperCase().replace(/[\s-]/g, '');
  if (!/^[A-Z0-9]{6}$/.test(s)) return null;
  let letters = 0, digits = 0;
  for (const c of s) {
    if (LETTERS.includes(c)) letters++;
    else if (DIGITS.includes(c)) digits++;
    else return null;                                    // I or O
  }
  return letters === 3 && digits === 3 ? s : null;
}

/** "K7M4P2" -> "K7M-4P2" for emails. */
export const formatOtp = (code) => `${code.slice(0, 3)}-${code.slice(3)}`;

function hashOtp(code, userId, purpose) {
  return crypto.createHmac('sha256', PEPPER)
    .update(`${purpose}\0${userId}\0${code}`)
    .digest();
}

/**
 * Create (or replace) the active code for (user, purpose).
 * Returns the plaintext code to email, or null if the cooldown is running.
 * Replacing a code resets its attempt counter, which the cooldown bounds.
 */
export async function issueOtp(db, userId, purpose) {
  if (!PURPOSES.has(purpose)) throw new Error(`unknown OTP purpose ${purpose}`);
  const code = generateOtp();
  const r = await db.query(
    `INSERT INTO email_otps (user_id, purpose, code_hash, expires_at)
     VALUES ($1, $2, $3, now() + make_interval(secs => $4))
     ON CONFLICT (user_id, purpose) WHERE used = FALSE DO UPDATE
        SET code_hash  = EXCLUDED.code_hash,
            attempts   = 0,
            expires_at = EXCLUDED.expires_at,
            created_at = now()
      WHERE email_otps.created_at < now() - make_interval(secs => $5)
     RETURNING id`,
    [userId, purpose, hashOtp(code, userId, purpose), OTP_TTL_S, OTP_RESEND_COOLDOWN_S]
  );
  return r.rowCount === 1 ? code : null;
}

/**
 * Check and burn a code. MUST run inside a transaction (uses FOR UPDATE), and
 * the caller must COMMIT even when this returns false, so failed attempts count.
 */
export async function consumeOtp(db, userId, purpose, code) {
  const { rows } = await db.query(
    `SELECT id, code_hash FROM email_otps
      WHERE user_id = $1 AND purpose = $2 AND used = FALSE AND expires_at > now()
      FOR UPDATE`,
    [userId, purpose]
  );
  const row = rows[0];
  if (!row || !code) return false;

  const ok = crypto.timingSafeEqual(hashOtp(code, userId, purpose), row.code_hash);
  if (ok) {
    await db.query('UPDATE email_otps SET used = TRUE WHERE id = $1', [row.id]);
    return true;
  }
  // RHS "attempts" is the old value in Postgres.
  await db.query(
    `UPDATE email_otps
        SET attempts = attempts + 1,
            used     = (attempts + 1 >= $2)
      WHERE id = $1`,
    [row.id, OTP_MAX_ATTEMPTS]
  );
  return false;
}

export async function purgeExpiredOtps(db) {
  await db.query(`DELETE FROM email_otps WHERE expires_at < now() - interval '1 day'`);
}

/**
 * Deletes the pending (unused) code(s) of a user: one purpose, or all of them.
 * Used (1) when the mail could not be sent, so the resend cooldown does not
 * lock the user out of a code they never received, and (2) when the recovery
 * e-mail changes, so a code sent to the OLD address can never be used.
 */
export async function discardOtps(db, userId, purpose = null) {
  if (purpose !== null && !PURPOSES.has(purpose)) throw new Error(`unknown OTP purpose ${purpose}`);
  await db.query(
    `DELETE FROM email_otps
      WHERE user_id = $1 AND ($2::text IS NULL OR purpose = $2) AND used = FALSE`,
    [userId, purpose]
  );
}
