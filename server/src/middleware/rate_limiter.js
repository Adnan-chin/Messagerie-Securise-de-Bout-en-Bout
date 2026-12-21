// middleware/rate_limiter.js
// -----------------------------------------------------------------------------
// One factory for every rate limit of the API, so they all answer the same
// way (HTTP 429 + the same JSON body + standard RateLimit-* headers).
//
// Where the counters live:
//   REDIS_URL empty -> in this process's memory (express-rate-limit default
//                      store): enough for ONE server instance only.
//   REDIS_URL set   -> in Redis (rate-limit-redis), under a key prefix per limiter
//                      ("rl:<name>:"). All instances count together, so a client
//                      alternating between instances gets no extra requests.
//                      If Redis is unreachable the limited route answers 500: the
//                      limiters protect login and registration, so they FAIL
//                      CLOSED rather than open the door.
//
// Behind a reverse proxy, set TRUST_PROXY in .env (see index.js), otherwise
// every request seems to come from the proxy's IP and all users share one
// counter.
// -----------------------------------------------------------------------------
import { rateLimit } from 'express-rate-limit';
import { RedisStore } from 'rate-limit-redis';
import { sharedRedis } from '../lib/redis.js';

/**
 * @param {number} limit      requests allowed per window
 * @param {number} windowMs   window length in milliseconds
 * @param {object} [extra]    extra express-rate-limit options, e.g.
 *                            { keyGenerator } to count per user instead of per IP;
 *                            { name } = stable id of the limiter (Redis key prefix:
 *                            two limiters must never share one)
 */
export function makeLimiter(limit, windowMs, { name, ...extra } = {}) {
  const redis = sharedRedis();
  const store = redis && name
    ? new RedisStore({
      prefix: `rl:${name}:`,
      sendCommand: (command, ...args) => redis.call(command, ...args),
    })
    : undefined;
  if (redis && !name) console.warn('rate limiter without a name: counters stay local to this instance');
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: 'draft-7',   // RateLimit / RateLimit-Policy headers
    legacyHeaders: false,         // no X-RateLimit-* headers
    message: { error: 'rate_limited', message: 'too many requests, slow down' },
    ...(store ? { store } : {}),
    ...extra,
  });
}

// Tests run hundreds of requests from 127.0.0.1 in a few seconds: they set
// RATE_LIMIT_OFF=1 so the limits don't hide the behaviour under test.
// This flag is refused in production (see index.js).
export const rateLimitDisabled = process.env.RATE_LIMIT_OFF === '1';

/** Same as makeLimiter, but a no-op when RATE_LIMIT_OFF=1 (tests only). */
export function limiter(limit, windowMs, extra) {
  if (rateLimitDisabled) return (req, res, next) => next();
  return makeLimiter(limit, windowMs, extra);
}

export default limiter;
