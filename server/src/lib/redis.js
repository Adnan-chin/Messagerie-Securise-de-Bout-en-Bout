// lib/redis.js
// -----------------------------------------------------------------------------
// ONE place that knows how to reach Redis (high availability, see ws/cluster.js).
//
// REDIS_URL empty  -> SINGLE-INSTANCE mode: presence, handshake routes and rate
//                     counters live in this process's memory (as before; also
//                     what `npm test` and a plain `node index.js` use).
// REDIS_URL set    -> every instance shares that state through Redis, so several
//                     copies of the server can run behind Caddy.
//
//   redis://:<password>@redis:6379     (Docker Compose builds it from REDIS_PASSWORD)
//
// Everything stored in Redis is SOFT STATE: presence, routes of in-flight
// handshakes (120 s), token buckets. Losing Redis loses nothing that matters:
// instances re-register their sockets as soon as the connection is back
// (see "resync" in ws/cluster_redis.js). That is why Compose starts Redis with
// persistence turned off.
// -----------------------------------------------------------------------------
import Redis from 'ioredis';

export const redisUrl = (process.env.REDIS_URL ?? '').trim();
export const redisEnabled = redisUrl !== '';

/**
 * A new ioredis client. Errors are logged (message only: the URL holds the
 * password) and never thrown, otherwise an 'error' event would crash the process.
 *
 * @param {string} [url]    defaults to REDIS_URL
 * @param {string} [label]  shown in the log
 */
export function createRedisClient(url = redisUrl, label = 'redis') {
  const client = new Redis(url, {
    // Commands wait for the connection instead of failing at once during a
    // short Redis restart; a command that waits more than ~5 s fails.
    maxRetriesPerRequest: 2,
    enableOfflineQueue: true,
    retryStrategy: (times) => Math.min(times * 200, 2000),   // 0.2 s, 0.4 s ... max 2 s
    connectTimeout: 5000,
  });
  let lastLogged = 0;
  client.on('error', (err) => {
    // At most one line every 5 s while Redis is unreachable.
    if (Date.now() - lastLogged > 5000) {
      lastLogged = Date.now();
      console.error(`[${label}] ${err.message}`);
    }
  });
  return client;
}

// Shared client for commands that are not part of the WebSocket cluster
// (HTTP rate limits, /health). Created on first use; null in single-instance mode.
let shared = null;
export function sharedRedis() {
  if (!redisEnabled) return null;
  shared ??= createRedisClient(redisUrl, 'redis');
  return shared;
}

/** Closes the shared client (graceful shutdown, tests). */
export async function closeSharedRedis() {
  if (!shared) return;
  const c = shared;
  shared = null;
  try { await c.quit(); } catch { c.disconnect(); }
}
