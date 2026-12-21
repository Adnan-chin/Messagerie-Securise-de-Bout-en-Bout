// routes/messages.js  (mounted under /messages)
// -----------------------------------------------------------------------------
// Store-and-forward for end-to-end encrypted messages (guide §4.4, §7.2).
//
// The server never sees plaintext: it stores the opaque header / nonce /
// ciphertext produced by the client (XChaCha20-Poly1305), hands them to the
// receiver, and deletes them once acknowledged.
//
//   POST /messages        store one encrypted message for a recipient
//   GET  /messages        receiver fetches pending messages (paged by id)
//   POST /messages/ack    receiver confirms receipt -> rows are deleted
//
// Anti-replay on the server side (guide §6.5, §9.3): the table has
//   UNIQUE (session_id, sender_id, epoch, counter)
// so the same (epoch, counter) can never be stored twice for one session.
// The client still checks counters itself: the server is not trusted.
//
// Real-time: when a message is stored, notifyReceiver() (wired in index.js
// to the WebSocket gateway) pushes {type:"inbox", id} to the receiver if
// online, so it fetches right away instead of polling.
// -----------------------------------------------------------------------------
import express from 'express';
import pool from '../db/db.js';
import { requireAuth } from '../middleware/jwt.js';
import { limiter } from '../middleware/rate_limiter.js';
import { isValidUsername, isUint31, decodeB64, UUID_RE } from '../lib/validation.js';

const router = express.Router();

// ---------- Config ----------
const MAX_HEADER_BYTES = 4 * 1024;          // room for an X25519 key + ML-KEM-768 ciphertext (1088 B)
const MAX_CIPHERTEXT_BYTES = 64 * 1024;     // per message
const MIN_CIPHERTEXT_BYTES = 16;            // at least the Poly1305 tag
const NONCE_BYTES = 24;                     // XChaCha20-Poly1305 (guide §4): only 24-byte nonces
const MAX_PENDING_PER_PAIR = 1000;          // undelivered messages from one sender to one receiver
const FETCH_LIMIT_DEFAULT = 50;
const FETCH_LIMIT_MAX = 100;
const ACK_MAX_IDS = 500;
const RETENTION_DAYS = 30;                  // undelivered messages are dropped after this
const CLEANUP_INTERVAL_MS = 60 * 60 * 1000; // hourly
const ID_RE = /^[1-9][0-9]{0,18}$/;         // BIGSERIAL id, sent as a decimal string

// ---------- Real-time hook ----------
// Set once from index.js: setMessageNotifier(gateway.notifyInbox).
// Kept as an injected function so this route has no import of the gateway
// (no circular dependency, and the route can be tested without WebSockets).
let notifyReceiver = null;
export function setMessageNotifier(fn) { notifyReceiver = fn; }

// ---------- Router middleware ----------
// Order matters: authenticate BEFORE parsing the body, so an anonymous client
// can't make the server parse 128 KB of JSON.
router.use(requireAuth);
router.use(express.json({ limit: '128kb' }));   // base64 of 64 KB ciphertext + header
router.use((req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });

// 120 messages / minute, counted per USER (req.userId set by requireAuth),
// not per IP: users behind the same NAT don't share one counter.
const sendLimit = limiter(120, 60 * 1000, { name: 'messages-send', keyGenerator: (req) => `user:${req.userId}` });

const badInput = (res, message) => res.status(400).json({ error: 'invalid_input', message });

// ---------- POST /messages : store one encrypted message ----------
// Body: { to, session_id, epoch, counter, header, nonce, ciphertext }
//   header / nonce / ciphertext are standard base64.
// Idempotent: resending the same message (same session_id, epoch, counter and
// bytes) returns 200 with the original id, so an offline outbox can retry safely.
router.post('/', sendLimit, async (req, res) => {
  const { to, session_id, epoch, counter, header, nonce, ciphertext } = req.body ?? {};

  // 1. Validate everything before touching the database.
  let hdr, nc, ct;
  try {
    if (!isValidUsername(to)) throw new Error('invalid recipient');
    if (to === req.username) throw new Error('recipient = sender');
    if (typeof session_id !== 'string' || !UUID_RE.test(session_id)) {
      throw new Error('session_id must be a UUID');
    }
    if (!isUint31(epoch)) throw new Error('epoch must be an integer 0..2^31-1');
    if (!isUint31(counter)) throw new Error('counter must be an integer 0..2^31-1');
    hdr = decodeB64(header, 'header', { min: 1, max: MAX_HEADER_BYTES });
    nc  = decodeB64(nonce, 'nonce', { exact: NONCE_BYTES });
    ct  = decodeB64(ciphertext, 'ciphertext', { min: MIN_CIPHERTEXT_BYTES, max: MAX_CIPHERTEXT_BYTES });
  } catch (err) {
    return badInput(res, err.message);
  }

  const senderId = req.userId;                 // ALWAYS from the token, never from the body

  try {
    // 2. Resolve the recipient.
    const rcpt = await pool.query('SELECT id FROM users WHERE username = $1', [to]);
    if (rcpt.rowCount !== 1) {
      return res.status(404).json({ error: 'not_found', message: 'recipient not found' });
    }
    const receiverId = rcpt.rows[0].id;

    // 3. Cap the backlog one sender can build up for one receiver (anti-flooding).
    //    LIMIT inside the subquery: Postgres stops counting at the cap.
    const pending = await pool.query(
      `SELECT count(*)::int AS n FROM (
         SELECT 1 FROM messages
          WHERE receiver_id = $1 AND sender_id = $2
          LIMIT $3
       ) t`,
      [receiverId, senderId, MAX_PENDING_PER_PAIR]
    );
    if (pending.rows[0].n >= MAX_PENDING_PER_PAIR) {
      return res.status(429).json({
        error: 'mailbox_full',
        message: 'too many undelivered messages for this recipient',
      });
    }

    // 4. Insert. A second message with the same (session_id, sender_id,
    //    epoch, counter) hits the UNIQUE constraint and inserts nothing.
    const ins = await pool.query(
      `INSERT INTO messages
         (sender_id, receiver_id, session_id, epoch, counter, header, nonce, ciphertext)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       ON CONFLICT (session_id, sender_id, epoch, counter) DO NOTHING
       RETURNING id, created_at`,
      [senderId, receiverId, session_id, epoch, counter, hdr, nc, ct]
    );

    if (ins.rowCount === 1) {
      const { id, created_at } = ins.rows[0];
      // Push is best-effort: if it fails, the receiver still gets the message
      // on its next GET /messages.
      // (async since high availability: the event may travel through Redis; not awaited.)
      Promise.resolve()
        .then(() => notifyReceiver?.(receiverId, id, req.username))
        .catch((e) => console.error('notify failed:', e.message));
      return res.status(201).json({ id, created_at });
    }

    // 5. Conflict. Same bytes = harmless retry (200).
    //    Different bytes = replay or client bug (409): the stored row wins.
    const existing = await pool.query(
      `SELECT id, created_at, receiver_id, header, nonce, ciphertext
         FROM messages
        WHERE session_id = $1 AND sender_id = $2 AND epoch = $3 AND counter = $4`,
      [session_id, senderId, epoch, counter]
    );
    const row = existing.rows[0];
    if (row && row.receiver_id === receiverId
        && row.header.equals(hdr) && row.nonce.equals(nc) && row.ciphertext.equals(ct)) {
      return res.status(200).json({ id: row.id, created_at: row.created_at, duplicate: true });
    }
    // If row is undefined here, the original was already acknowledged and
    // deleted: refusing is still correct, the counter has been used.
    return res.status(409).json({
      error: 'conflict',
      message: '(session_id, epoch, counter) already used',
    });
  } catch (err) {
    console.error('store message failed:', err);
    return res.status(500).json({ error: 'server_error' });
  }
});

// ---------- GET /messages?after=<id>&limit=<n> : receiver fetches pending ----------
// Returns messages for the authenticated user with id > after, oldest first.
// Ids are strings (BIGINT may exceed Number.MAX_SAFE_INTEGER).
// Call again with after = next_after while more = true.
router.get('/', async (req, res) => {
  const after = String(req.query.after ?? '0');
  if (after !== '0' && !ID_RE.test(after)) return badInput(res, 'after must be a message id');

  const requested = Number.parseInt(req.query.limit ?? FETCH_LIMIT_DEFAULT, 10);
  const limit = Number.isInteger(requested)
    ? Math.min(Math.max(requested, 1), FETCH_LIMIT_MAX)
    : FETCH_LIMIT_DEFAULT;

  try {
    // receiver_id = req.userId: a user can only ever read its own mailbox.
    const { rows } = await pool.query(
      `SELECT m.id, u.username AS sender, m.session_id, m.epoch, m.counter,
              m.header, m.nonce, m.ciphertext, m.created_at
         FROM messages m
         JOIN users u ON u.id = m.sender_id
        WHERE m.receiver_id = $1 AND m.id > $2
        ORDER BY m.id
        LIMIT $3`,
      [req.userId, after, limit]
    );

    const messages = rows.map((r) => ({
      id: r.id,
      from: r.sender,
      session_id: r.session_id,
      epoch: r.epoch,
      counter: r.counter,
      header: r.header.toString('base64'),
      nonce: r.nonce.toString('base64'),
      ciphertext: r.ciphertext.toString('base64'),
      created_at: r.created_at,
    }));

    return res.json({
      messages,
      next_after: messages.length ? messages[messages.length - 1].id : after,
      more: messages.length === limit,
    });
  } catch (err) {
    console.error('fetch messages failed:', err);
    return res.status(500).json({ error: 'server_error' });
  }
});

// ---------- POST /messages/ack : receiver confirms receipt, rows are deleted ----------
// Body: { ids: ["123", "124", ...] }
// Ack only AFTER the client has decrypted and saved the message locally.
// Only the receiver can delete its own messages; unknown ids are ignored.
router.post('/ack', async (req, res) => {
  const ids = req.body?.ids;
  if (!Array.isArray(ids) || ids.length === 0 || ids.length > ACK_MAX_IDS) {
    return badInput(res, `ids must be an array of 1..${ACK_MAX_IDS} message ids`);
  }
  const clean = ids.map(String);
  if (!clean.every((id) => ID_RE.test(id))) return badInput(res, 'ids must be message ids');

  try {
    const result = await pool.query(
      'DELETE FROM messages WHERE receiver_id = $1 AND id = ANY($2::bigint[])',
      [req.userId, clean]
    );
    return res.json({ deleted: result.rowCount });
  } catch (err) {
    console.error('ack failed:', err);
    return res.status(500).json({ error: 'server_error' });
  }
});

// ---------- Retention ----------
// Messages never delivered within RETENTION_DAYS are dropped: the server is
// a mailbox, not an archive.
export async function purgeExpiredMessages() {
  await pool.query(
    `DELETE FROM messages WHERE created_at < now() - $1 * interval '1 day'`,
    [RETENTION_DAYS]
  );
}

setInterval(() => {
  purgeExpiredMessages().catch((err) => console.error('message cleanup failed:', err.message));
}, CLEANUP_INTERVAL_MS).unref();

export default router;
