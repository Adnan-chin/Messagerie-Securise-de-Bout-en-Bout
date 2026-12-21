// server/src/middleware/jwt.js
// Access tokens  : PQ-JWT (ML-DSA-65), 15 min, stateless, sent as "Authorization: Bearer".
// Refresh tokens : 32 random bytes, httpOnly cookie, SHA-256 hash stored in Postgres,
//                  single use, rotated on every /auth/refresh.
//                  Tokens from one login form a "family": replaying a used token
//                  revokes the whole family. A login lasts at most 30 days.
import 'dotenv/config';
import fs from 'node:fs';
import crypto from 'node:crypto';
import {
  generateKeyPair, sign, verify, importKey,
  TokenExpiredError, SignatureError,
} from '@pq-jwt/core';
import pool from '../db/db.js';

// ---------- Config ----------
const ALG = 'ML-DSA-65';
const ISSUER = 'secure-messenger';
const ACCESS_EXPIRES_IN = '15m';                          // guide §2.1
const REFRESH_TTL_MS = 7 * 24 * 60 * 60 * 1000;           // one refresh token: 7 days
const REFRESH_FAMILY_TTL_MS = 30 * 24 * 60 * 60 * 1000;   // one login: 30 days max
const REUSE_GRACE_MS = 10 * 1000;                         // concurrent-refresh window
export const REFRESH_COOKIE = 'rt';

const refreshCookieBase = {
  httpOnly: true,                                   // JS in the page cannot read it
  sameSite: 'strict',
  // HTTPS only: always in production, or whenever COOKIE_SECURE=1 (docker-compose sets it,
  // because Caddy terminates TLS). COOKIE_SECURE=0 only for plain-HTTP local dev.
  secure: process.env.COOKIE_SECURE ? process.env.COOKIE_SECURE === '1' : process.env.NODE_ENV === 'production',
  path: '/auth',                                    // sent ONLY to /auth/* routes
};

// ---------- Secrets: /run/secrets/<name> in Docker, env var in local dev ----------
function readSecret(name, envVar) {
  const path = `/run/secrets/${name}`;
  if (fs.existsSync(path)) return fs.readFileSync(path, 'utf8').trim();
  return process.env[envVar] || null;
}

// ---------- Keys ----------
let publicKey, secretKey;
const pkHex = readSecret('pq_jwt_public', 'PQ_JWT_PUBLIC_KEY');
const skHex = readSecret('pq_jwt_secret', 'PQ_JWT_SECRET_KEY');

if (pkHex && skHex) {
  publicKey = importKey(pkHex);
  secretKey = importKey(skHex);
} else {
  if (process.env.NODE_ENV === 'production') {
    throw new Error('PQ-JWT keys missing (secrets pq_jwt_public / pq_jwt_secret)');
  }
  console.warn('[jwt] no keys found: using ephemeral keys (tokens die on restart)');
  ({ publicKey, secretKey } = generateKeyPair(ALG));
}

// =====================================================================
// ACCESS TOKENS (PQ-JWT)
// =====================================================================

export function issue_pq_jwt(userId, username) {
  if (userId === undefined || userId === null) throw new Error('userId required');
  return sign({ sub: String(userId), username, typ: 'access' }, secretKey, {
    expiresIn: ACCESS_EXPIRES_IN,
    issuer: ISSUER,
  });
}

/** Reads the "alg" field of a JWT header without trusting anything else in it. */
function headerAlg(token) {
  try {
    const [h] = token.split('.');
    return JSON.parse(Buffer.from(h, 'base64url').toString('utf8')).alg ?? null;
  } catch {
    return null;
  }
}

/** Returns the claims of a valid ACCESS token, or null. */
export function pq_jwt_verify(token) {
  if (typeof token !== 'string' || token.length === 0) return null;

  // Pin the algorithm ourselves rather than relying on the library's default.
  // CHECK ONCE: decode the header of a token issued by issue_pq_jwt and confirm
  // its "alg" is exactly ALG. If the library writes a different identifier,
  // change ALG's comparison here, or every token will be rejected.
  if (headerAlg(token) !== ALG) {
    console.warn('[jwt] unexpected alg in token header');
    return null;
  }

  try {
    const decoded = verify(token, publicKey, { issuer: ISSUER });
    // TODO: check @pq-jwt/core's docs for the real return shape and drop the fallback.
    const claims = decoded?.payload ?? decoded;
    return claims?.typ === 'access' ? claims : null;  // reject any other token type
  } catch (err) {
    if (err instanceof TokenExpiredError) console.info('[jwt] expired token');
    else if (err instanceof SignatureError) console.warn('[jwt] bad signature');
    else console.warn('[jwt] verify failed:', err.message);
    return null;
  }
}

/** Express middleware: protects REST routes. Sets req.userId and req.username. */
export function requireAuth(req, res, next) {
  const header = req.headers.authorization ?? '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  const claims = token && pq_jwt_verify(token);
  const userId = Number(claims?.sub);
  if (!claims || !Number.isSafeInteger(userId) || userId <= 0) {
    return res.status(401).json({ error: 'unauthorized', message: 'invalid or expired token' });
  }
  req.userId = userId;
  req.username = claims.username;
  next();
}

// =====================================================================
// REFRESH TOKENS (opaque, stored hashed, single use, grouped in families)
// =====================================================================

const sha256 = (token) => crypto.createHash('sha256').update(token).digest();
const newRawToken = () => crypto.randomBytes(32).toString('base64url');   // 43 chars

/** Cheap shape check before hashing / hitting the database. */
const isTokenShape = (t) => typeof t === 'string' && /^[A-Za-z0-9_-]{43}$/.test(t);

/**
 * Starts a new family (call after a successful login).
 * Returns { token, expiresAt }.
 */
export async function createRefreshToken(userId) {
  const token = newRawToken();
  const { rows } = await pool.query(
    `INSERT INTO refresh_tokens
       (token_hash, family_id, user_id, expires_at, family_expires_at)
     VALUES ($1, $2, $3,
             now() + $4 * interval '1 millisecond',
             now() + $5 * interval '1 millisecond')
     RETURNING expires_at`,
    [sha256(token), crypto.randomUUID(), userId, REFRESH_TTL_MS, REFRESH_FAMILY_TTL_MS]
  );
  return { token, expiresAt: rows[0].expires_at };
}

/**
 * Consumes a refresh token and issues its successor, in one transaction.
 * Returns:
 *   { userId, username, refreshToken, expiresAt }  on success
 *   { retry: true }  the token was used a moment ago by a concurrent request:
 *                    don't clear the cookie, the client should retry
 *   null             invalid, expired, or replayed (family revoked)
 */
export async function rotateRefreshToken(token) {
  if (!isTokenShape(token)) return null;
  const hash = sha256(token);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // FOR UPDATE serializes concurrent refreshes of the same token: the second
    // request waits here until the first commits, then sees used_at set.
    const { rows } = await client.query(
      `SELECT r.user_id, r.family_id, r.family_expires_at, r.used_at, u.username,
              r.expires_at > now() AS live,
              r.used_at > now() - $2 * interval '1 millisecond' AS in_grace
         FROM refresh_tokens r
         JOIN users u ON u.id = r.user_id
        WHERE r.token_hash = $1
        FOR UPDATE OF r`,
      [hash, REUSE_GRACE_MS]
    );
    const row = rows[0];

    if (!row || !row.live) {
      await client.query('ROLLBACK');
      return null;
    }

    if (row.used_at) {
      if (row.in_grace) {
        await client.query('ROLLBACK');
        return { retry: true };
      }
      // Replay outside the grace window: assume the token was stolen.
      await client.query('DELETE FROM refresh_tokens WHERE family_id = $1', [row.family_id]);
      await client.query('COMMIT');
      console.warn(`[jwt] refresh token reuse: user ${row.user_id}, family ${row.family_id} revoked`);
      return null;
    }

    await client.query(
      'UPDATE refresh_tokens SET used_at = now() WHERE token_hash = $1',
      [hash]
    );

    const next = newRawToken();
    const ins = await client.query(
      `INSERT INTO refresh_tokens
         (token_hash, family_id, user_id, expires_at, family_expires_at)
       VALUES ($1, $2, $3,
               LEAST(now() + $4 * interval '1 millisecond', $5),
               $5)
       RETURNING expires_at`,
      [sha256(next), row.family_id, row.user_id, REFRESH_TTL_MS, row.family_expires_at]
    );

    await client.query('COMMIT');
    return {
      userId: row.user_id,
      username: row.username,
      refreshToken: next,
      expiresAt: ins.rows[0].expires_at,
    };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

/** Logout on this device: revokes every token of the presented token's family. */
export async function revokeRefreshFamily(token) {
  if (!isTokenShape(token)) return;
  await pool.query(
    `DELETE FROM refresh_tokens
      WHERE family_id IN (SELECT family_id FROM refresh_tokens WHERE token_hash = $1)`,
    [sha256(token)]
  );
}

/** Logout on all devices. */
export async function revokeAllRefreshTokens(userId) {
  await pool.query('DELETE FROM refresh_tokens WHERE user_id = $1', [userId]);
}

/** Periodic cleanup. Used rows are kept until they expire, for reuse detection. */
export async function purgeExpiredRefreshTokens() {
  await pool.query('DELETE FROM refresh_tokens WHERE expires_at < now()');
}

// =====================================================================
// HELPERS FOR ROUTES
// =====================================================================

/** Sets the refresh cookie so the browser drops it when the token expires. */
export function setRefreshCookie(res, token, expiresAt) {
  res.cookie(REFRESH_COOKIE, token, {
    ...refreshCookieBase,
    maxAge: Math.max(0, new Date(expiresAt).getTime() - Date.now()),
  });
}

export function clearRefreshCookie(res) {
  res.clearCookie(REFRESH_COOKIE, refreshCookieBase);
}

/** After a successful login: starts a refresh family, sets the cookie, returns an access token. */
export async function issueTokens(res, userId, username) {
  const { token, expiresAt } = await createRefreshToken(userId);
  setRefreshCookie(res, token, expiresAt);
  return issue_pq_jwt(userId, username);
}