// routes/health.js  (mounted under /health)
// -----------------------------------------------------------------------------
// GET /health -> 200 {"status":"ok","db":true}      (format of guide §1.4)
//                503 {"status":"error","db":false}  database unreachable
// With REDIS_URL set the body also carries "redis": true | false, and Redis
// being unreachable gives 503 too (an instance without Redis cannot serve
// presence nor relay: the load balancer must stop sending it traffic).
//
// Used by the Docker healthcheck of the app container and by monitoring.
// No authentication, and nothing about the error is returned: a public
// endpoint must not reveal the database host or the Postgres error.
// -----------------------------------------------------------------------------
import express from 'express';
import pool from '../db/db.js';
import { sharedRedis } from '../lib/redis.js';

const router = express.Router();

router.get('/', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  try {
    await pool.query('SELECT 1');              // cheapest possible round trip
  } catch (err) {
    console.error('health check: database unreachable:', err.message);
    return res.status(503).json({ status: 'error', db: false });
  }
  const redis = sharedRedis();
  if (!redis) return res.status(200).json({ status: 'ok', db: true });
  try {
    await redis.ping();
    return res.status(200).json({ status: 'ok', db: true, redis: true });
  } catch (err) {
    console.error('health check: redis unreachable:', err.message);
    return res.status(503).json({ status: 'error', db: true, redis: false });
  }
});

export default router;
