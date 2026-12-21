// users.js  (mounted under /users)
// -----------------------------------------------------------------------------
// Public key directory and user list.
//   GET /users                  -> [{ username, online }]   (contract §6, Step 8)
//   GET /users/:username/keys   -> the user's public key bundle (needed at Step 3)
//
// ADDED (todo 1.1, public / private accounts):
//   GET   /users?q=<text>        -> same array, filtered (see "Visibility rule")
//   GET   /users?after=<name>&limit=<n>
//                                -> next page; the cursor for the following page
//                                   is in the "X-Next-After" response header
//   GET   /users/me/visibility   -> { is_public }   (ADDED: current setting,
//                                   so the frontend can show the toggle state)
//   PATCH /users/me/visibility   -> { is_public: true | false }
//
// ADDED (presence): GET /users only reports `online` for users the caller is
// allowed to see (public users, or a private user named exactly in q). The
// WebSocket gateway applies the SAME rule to {type:"presence"} frames, see
// ws/gateway.js. When a user changes visibility, PATCH below calls the
// gateway (setVisibilityNotifier) so live presence follows immediately.
//
// Both routes require a valid JWT ("Authorization: Bearer <token>").
// (The PATCH route added below requires it too.)
//
// The server only hands out PUBLIC keys. It also returns bundle_sig so that the
// client checks the bundle itself with sign_pub: the client must never trust
// the server blindly (a malicious server could swap x25519_pub or kem_pub).
// Detecting a swapped sign_pub is the job of the security fingerprint.
//
// ADDED: the keys response now also carries key_version and keys_updated_at.
// key_version goes up each time the user resets their keys through email
// recovery (/auth/recovery/complete). A client that pinned an older sign_pub
// or sees a higher key_version MUST warn before sending: either the contact
// recovered their account, or someone took over their recovery email.
//
// Visibility rule (ADDED):
//   * is_public = TRUE  -> listed by GET /users and found by prefix search.
//   * is_public = FALSE -> never listed, never found by prefix; returned only
//                          when q is EXACTLY their username. The keys route
//                          works for everyone: if you know the exact name,
//                          you can start a chat.
// -----------------------------------------------------------------------------
import express from 'express';
import pool from '../db/db.js';
import { requireAuth } from '../middleware/jwt.js'; // ".js" is mandatory with ES modules
import { USERNAME_RE } from '../lib/validation.js';  // one rule for the whole app
import { limiter } from '../middleware/rate_limiter.js';

// ADDED: per-USER limits (not per IP: a whole campus can share one IP).
// A private account is found only by its exact name, and both the search
// (q = exact name) and the keys route (200 vs 404) answer "does this name
// exist?". Without a limit, a logged-in client could test thousands of
// guesses. Normal use (list refresh, a few searches) stays far below.
const perUser = { keyGenerator: (req) => `user:${req.userId}` };
const listLimit   = limiter(120, 60 * 1000, { ...perUser, name: 'users-list' });             // all GET /users: 120 / min
const searchLimit = limiter(30, 60 * 1000, {                       // GET /users?q=...: 30 / min
  ...perUser,
  name: 'users-search',
  skip: (req) => typeof req.query.q !== 'string' || req.query.q.trim() === '',
});
const keysLimit   = limiter(60, 60 * 1000, { ...perUser, name: 'users-keys' });              // GET /users/:name/keys: 60 / min

const router = express.Router();

// ADDED: JSON body parser for PATCH /users/me/visibility only needs a few
// bytes ({ "is_public": false }), so the limit is tiny.
router.use(express.json({ limit: '1kb' }));

// ---------- Config ----------

// Upper bound on the user list, so one request can never dump a huge table.
// Plenty for a demo; add pagination if the project ever needs more.
// (ADDED: pagination now exists via ?after= and ?limit=; MAX_USERS stays the
// default AND the maximum page size, so the old behaviour is unchanged.)
const MAX_USERS = 200;

// ADDED: search text follows the username alphabet, without the 3-char minimum
// (an empty q means "no filter", "al" is a valid prefix).
const QUERY_RE = /^[a-z0-9_]{0,20}$/;

// ---------- Helpers ----------

// Error format shared by every route (contract §6):
//   { "error": { "code": "NOT_FOUND", "message": "..." } }
function sendError(res, status, code, message) {
  return res.status(status).json({ error: { code, message } });
}

// Postgres returns BYTEA columns as Node Buffers; the contract wants
// standard base64 (with padding) in JSON.
const b64 = (buf) => Buffer.from(buf).toString('base64');

// ADDED: hook to the WebSocket gateway, set once from index.js:
//   setVisibilityNotifier(gateway.setVisibility)
// Same pattern as setMessageNotifier() in routes/messages.js. It stays null in
// tests that build the app without a gateway: the PATCH still works, there is
// just no live presence to update.
let notifyVisibility = null;
export function setVisibilityNotifier(fn) { notifyVisibility = fn; }

// ADDED (high availability): who is online is answered by the gateway, which
// asks the cluster (memory of this process, or Redis shared by every instance):
//   setPresenceReader(gateway.onlineAmong)
// fn(ids) -> Promise<Set<id>>. Without a gateway nobody is online (honest answer).
let readOnline = async () => new Set();
export function setPresenceReader(fn) { readOnline = fn; }

// ADDED: in SQL LIKE, "_" means "any one character" and "%" means "anything".
// Usernames may contain "_", so it must be escaped, otherwise q = "a_b" would
// also match "axb". Backslash is Postgres's default LIKE escape character.
const escapeLike = (s) => s.replace(/[\\%_]/g, (c) => '\\' + c);

// ---------- GET /users ----------
// Returns every user except the caller, with their presence.
// Response: 200 [{ username, online }]
//
// ADDED: only PUBLIC users are listed, plus a private user when q is exactly
// their username. Optional query parameters (all optional, so old clients
// that call plain GET /users keep working):
//   q      prefix to search for (lowercase letters, digits, "_")
//   after  username cursor: return names strictly after it (keyset pagination)
//   limit  page size, 1..MAX_USERS (default MAX_USERS)
// The response body is still a plain array (contract §6). When more results
// exist, the next cursor is sent in the "X-Next-After" header.
router.get('/', requireAuth, listLimit, searchLimit, async (req, res) => {
  // ADDED: read and validate the optional parameters. typeof checks reject
  // arrays such as ?q=a&q=b, which Express would otherwise pass through.
  const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
  const after = typeof req.query.after === 'string' ? req.query.after : '';
  const limit = Math.min(
    Math.max(Number.parseInt(req.query.limit, 10) || MAX_USERS, 1),
    MAX_USERS
  );

  if (!QUERY_RE.test(q)) {
    return sendError(res, 400, 'BAD_REQUEST', 'invalid search query');
  }
  if (after && !USERNAME_RE.test(after)) {
    return sendError(res, 400, 'BAD_REQUEST', 'invalid cursor');
  }

  try {
    // Parameterized query: req.userId is never concatenated into the SQL.
    // The caller is excluded: you don't need yourself in your contact list.
    //
    // ADDED conditions:
    //   username > $2        keyset pagination ('' = start from the beginning)
    //   is_public AND LIKE   public users matching the prefix ('%' when q = '')
    //   OR username = $4     a private (or public) user named exactly q;
    //                        q = '' matches nobody (usernames have 3+ chars)
    // We ask for limit + 1 rows: if the extra row comes back, a next page exists.
    // Uses the partial index users_public_username_prefix_idx for the prefix
    // part and the UNIQUE index on username for the exact part.
    const { rows } = await pool.query(
      `SELECT id, username
         FROM users
        WHERE id <> $1
          AND username > $2
          AND ((is_public AND username LIKE $3) OR username = $4)
        ORDER BY username
        LIMIT $5`,
      [req.userId, after, `${escapeLike(q)}%`, q, limit + 1]
    );

    // ADDED: drop the extra row and expose the cursor for the next page.
    const page = rows.slice(0, limit);
    if (rows.length > limit) {
      res.set('X-Next-After', page[page.length - 1].username);
    }

    // "online" comes from the presence directory (memory or Redis), not from the database:
    // presence changes every second, it has nothing to do in Postgres.
    // The internal id is NOT sent: the client identifies users by username.
    // (ADDED: is_public is not sent either, so a client can't tell a private
    // account apart from a public one it found by exact name.)
    // (ADDED: `online` is safe to report here: every row in `page` is a user
    // the caller may see, public or named exactly in q.)
    const onlineIds = await readOnline(page.map((u) => u.id));
    const users = page.map((u) => ({
      username: u.username,
      online: onlineIds.has(u.id),
    }));

    return res.json(users);
  } catch (err) {
    // Express 5 would forward a rejected promise to the error handler, but
    // catching here lets us answer with the contract's error format.
    console.error('list users failed:', err.message);
    return sendError(res, 500, 'SERVER_ERROR', 'internal error');
  }
});

// ---------- GET /users/me/visibility ---------- (ADDED)
// Response: 200 { is_public }
// Lets the frontend show the current state of the public/private toggle
// (the JWT only carries the id and the username, not this setting).
router.get('/me/visibility', requireAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT is_public FROM users WHERE id = $1', [req.userId]
    );
    // The account can only be missing if it was deleted after the token was
    // issued: treat it like any unknown resource.
    if (rows.length === 0) return sendError(res, 404, 'NOT_FOUND', 'user not found');
    res.set('Cache-Control', 'no-store');
    return res.json({ is_public: rows[0].is_public });
  } catch (err) {
    console.error('read visibility failed:', err.message);
    return sendError(res, 500, 'SERVER_ERROR', 'internal error');
  }
});

// ---------- PATCH /users/me/visibility ---------- (ADDED)
// Body: { "is_public": true | false }
// Response: 200 { is_public }
//           400 BAD_REQUEST if is_public is missing or not a boolean
// Declared before "/:username/keys" for readability; there is no clash anyway
// ("me" fails USERNAME_RE: 3 characters minimum).
router.patch('/me/visibility', requireAuth, async (req, res) => {
  const isPublic = req.body?.is_public;

  // Strict boolean: "false" (a string) or 0 would be ambiguous, so refuse them.
  if (typeof isPublic !== 'boolean') {
    return sendError(res, 400, 'BAD_REQUEST', 'is_public must be a boolean');
  }

  try {
    // The user changes only their own row: the id comes from the JWT,
    // never from the body or the URL.
    await pool.query(
      'UPDATE users SET is_public = $2 WHERE id = $1',
      [req.userId, isPublic]
    );
    // ADDED: tell the WebSocket gateway, so presence frames follow the new
    // setting right away (public -> broadcast to all; private -> hidden from
    // everyone who didn't name this user exactly). A failure here must not
    // undo the change already saved in the database: log it and go on.
    try { await notifyVisibility?.(req.userId, isPublic); } catch (e) { console.error('visibility notify failed:', e.message); }
    res.set('Cache-Control', 'no-store');
    return res.json({ is_public: isPublic });
  } catch (err) {
    console.error('update visibility failed:', err.message);
    return sendError(res, 500, 'SERVER_ERROR', 'internal error');
  }
});

// ---------- GET /users/:username/keys ----------
// Returns the public key bundle the client needs to open a session (Step 3).
// Response: 200 { username, sign_pub, x25519_pub, kem_pub, bundle_sig }
//           (ADDED fields: key_version, keys_updated_at)
//           400 BAD_REQUEST if the username is malformed
//           404 NOT_FOUND   if nobody has that username
// ADDED: works for private users too (you need their exact name).
router.get('/:username/keys', requireAuth, keysLimit, async (req, res) => {
  const { username } = req.params;

  // Validate before touching the database
  if (!USERNAME_RE.test(username)) {
    return sendError(res, 400, 'BAD_REQUEST', 'invalid username');
  }

  try {
    // ADDED columns: key_version, keys_updated_at (see header comment).
    const { rows } = await pool.query(
      `SELECT username, sign_pub, x25519_pub, kem_pub, bundle_sig,
              key_version, keys_updated_at
         FROM users
        WHERE username = $1`,
      [username]
    );

    if (rows.length === 0) {
      return sendError(res, 404, 'NOT_FOUND', 'user not found');
    }

    const u = rows[0];
    // Public keys can change if a user re-registers in a later version:
    // tell browsers and proxies not to cache an old bundle.
    // (ADDED: they also change after an email recovery, see key_version.)
    res.set('Cache-Control', 'no-store');
    return res.json({
      username: u.username,
      sign_pub: b64(u.sign_pub),     // Ed25519, 32 bytes
      x25519_pub: b64(u.x25519_pub), // X25519, 32 bytes
      kem_pub: b64(u.kem_pub),       // ML-KEM-768, 1184 bytes
      bundle_sig: b64(u.bundle_sig), // Ed25519 sig of (x25519_pub || kem_pub), 64 bytes
                                     // ADDED NOTE: since audit §4.2 the signed message is
                                     // len-prefixed ("bundle-v2", username, sign_pub, x25519_pub, kem_pub),
                                     // see bundleMessage() in routes/auth.js. The client must
                                     // verify against THAT message, not the old concatenation.
      key_version: u.key_version,            // ADDED: 1 at registration, +1 per recovery
      keys_updated_at: u.keys_updated_at,    // ADDED: when the current keys were set
    });
  } catch (err) {
    console.error('get keys failed:', err.message);
    return sendError(res, 500, 'SERVER_ERROR', 'internal error');
  }
});

export default router;
