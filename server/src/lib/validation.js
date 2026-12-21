// lib/validation.js
// -----------------------------------------------------------------------------
// Input rules shared by every route and by the WebSocket gateway.
//
// Why one file: before this, auth.js accepted [a-zA-Z0-9_.-]{3,32} while
// users.js and frames.js required [a-z0-9_]{3,20}. A user registered as
// "Alice" could log in but could never be found by /users/:username/keys or
// receive a WebSocket frame (audit §4.3, "Noms d'utilisateur cohérents").
// The SAME rule is enforced by a CHECK constraint in db/init/01_schema.sql, so the
// database refuses a bad name even if a future route forgets to validate it.
// -----------------------------------------------------------------------------

/** Contract §6: lowercase letters, digits and underscore, 3 to 20 chars. */
export const USERNAME_RE = /^[a-z0-9_]{3,20}$/;

/**
 * Standard base64 WITH padding (contract §6, rule 1).
 * Buffer.from(s, 'base64') alone is NOT a validator: it silently skips invalid
 * characters and accepts the URL-safe alphabet, so "AAAA!!!!" would decode.
 */
export const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** UUID in its canonical text form (session_id in POST /messages). */
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Largest value of a Postgres INT column (epoch, counter). */
export const INT32_MAX = 2_147_483_647;

export function isValidUsername(u) {
  return typeof u === 'string' && USERNAME_RE.test(u);
}

/** Integer that fits in a signed 32-bit Postgres INT and is not negative. */
export function isUint31(n) {
  return Number.isInteger(n) && n >= 0 && n <= INT32_MAX;
}

/**
 * Strict base64 decode with length checks. Throws an Error whose message is
 * safe to send back to the client (it only names the field).
 *
 * @param {unknown} value   the base64 string received in JSON
 * @param {string}  name    field name, used in the error message
 * @param {object}  opts
 *   exact   : the decoded length must be exactly this many bytes
 *   min/max : otherwise, the decoded length must be within [min, max]
 * @returns {Buffer}
 */
export function decodeB64(value, name, { exact, min = 1, max = Infinity } = {}) {
  if (typeof value !== 'string' || value.length === 0 || !B64_RE.test(value)) {
    throw new Error(`${name} must be standard base64`);
  }
  const buf = Buffer.from(value, 'base64');
  if (exact !== undefined) {
    if (buf.length !== exact) throw new Error(`${name} must be ${exact} bytes`);
  } else if (buf.length < min || buf.length > max) {
    throw new Error(`${name} must be ${min}-${max} bytes`);
  }
  return buf;
}

// -----------------------------------------------------------------------------
// Recovery e-mail (moved here from routes/auth.js so the route and the tests
// share ONE rule; the client mirrors it in client/src/services/api.js).
// -----------------------------------------------------------------------------

// local part: letters/digits/ASCII specials of RFC 5322 "atext", dots between
// atoms (no leading, trailing or double dot). domain: dot-separated labels
// (letters/digits/hyphen, not starting or ending with a hyphen), alphabetic TLD
// of 2+ chars. Unicode letters are allowed (u flag). No whitespace, no quote,
// no angle bracket, so a value can never break out of a mail header.
const ATOM = "[\\p{L}\\p{N}!#$%&'*+/=?^_`{|}~-]+";
const LABEL = '[\\p{L}\\p{N}](?:[\\p{L}\\p{N}-]{0,61}[\\p{L}\\p{N}])?';
export const EMAIL_RE = new RegExp(
  `^${ATOM}(?:\\.${ATOM})*@(?:${LABEL}\\.)+[\\p{L}]{2,63}$`, 'u',
);

/** Trimmed + lowercased address, or null if it is not a valid e-mail. */
export function normalizeEmail(v) {
  if (typeof v !== 'string') return null;
  const e = v.trim().toLowerCase();
  if (e.length > 254) return null;
  const at = e.lastIndexOf('@');
  if (at < 1 || at > 64) return null;                  // local part: 1..64 chars
  return EMAIL_RE.test(e) ? e : null;
}

/** "alice@example.com" -> "a***e@example.com": enough to recognise it, not to read it. */
export function maskEmail(email) {
  const at = email.lastIndexOf('@');
  const local = email.slice(0, at);
  const shown = local.length <= 2 ? `${local[0]}***` : `${local[0]}***${local[local.length - 1]}`;
  return `${shown}${email.slice(at)}`;
}
