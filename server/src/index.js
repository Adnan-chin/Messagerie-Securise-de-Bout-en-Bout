// index.js
// -----------------------------------------------------------------------------
// Entry point: starts the HTTP server and the WebSocket gateway on ONE port.
//
//   HTTP : http://localhost:$PORT   (REST: /auth, /users, /messages, /health)
//   WS   : ws://localhost:$PORT/ws
//
// Several copies of this process can run side by side behind Caddy when REDIS_URL
// is set: presence, handshake routes and rate counters are then shared through
// Redis (see ws/cluster.js). INSTANCE_ID names the copy in logs and in Redis.
//
// On SIGTERM (docker stop) / SIGINT (Ctrl+C) it shuts down cleanly:
//   1. stop accepting new connections,
//   2. close WebSockets with code 1001 so clients know they can reconnect,
//   3. close the Postgres pool and the Redis connections,
//   4. exit. If something hangs, force exit after 10 s.
// -----------------------------------------------------------------------------
import 'dotenv/config';
import { createApp } from './app.js';
import { attachGateway } from './ws/gateway.js';
import { setMessageNotifier } from './routes/messages.js';
import { setVisibilityNotifier, setPresenceReader } from './routes/users.js'; // ADDED: live public/private presence
import { verifyMailer } from './lib/mailer.js';   // ADDED: SMTP self-check at startup
import pool from './db/db.js';
import { createClusterFromEnv } from './ws/cluster.js';
import { closeSharedRedis, redisEnabled } from './lib/redis.js';

// ---------- Config from the environment ----------
const PORT = Number(process.env.PORT) || 4040;

// Comma-separated list, e.g. "http://localhost:5173,https://chat.example.org"
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS ?? '')
  .split(',').map((s) => s.trim()).filter(Boolean);

// The test-only switch that disables rate limits must never reach production.
if (process.env.NODE_ENV === 'production' && process.env.RATE_LIMIT_OFF === '1') {
  console.error('RATE_LIMIT_OFF=1 is not allowed in production');
  process.exit(1);
}

// ---------- Start ----------
// Shared state first: with Redis, an instance must be known to the others
// BEFORE it accepts a single socket.
const cluster = await createClusterFromEnv();
await cluster.start();
console.log(`cluster: instance "${cluster.instanceId}", ${redisEnabled ? 'state shared through Redis' : 'single instance (REDIS_URL empty)'}`);

const app = createApp();

// app.listen() returns the HTTP server: the WebSocket gateway shares it.
const server = app.listen(PORT, () => {
  console.log(`HTTP on http://localhost:${PORT}`);
  console.log(`WebSocket on ws://localhost:${PORT}/ws`);
  if (ALLOWED_ORIGINS.length === 0) {
    console.warn('ALLOWED_ORIGINS is empty: WebSocket Origin check disabled (dev only)');
  }
});

// ADDED: tells in the log, right at startup, whether the confirmation / recovery
// mails can really leave (wrong app password, blocked port...). Never blocks the start.
verifyMailer().catch((err) => console.error('[mail] self-check crashed:', err?.message));

// WebSocket gateway: {type:"auth", token} first frame, then presence + relay.
const gateway = attachGateway(server, { allowedOrigins: ALLOWED_ORIGINS, cluster });

// POST /messages -> {type:"inbox"} push to the receiver if online.
setMessageNotifier(gateway.notifyInbox);

// ADDED: PATCH /users/me/visibility -> the gateway re-filters presence frames
// for that user right away (see setVisibility() in ws/gateway.js).
setVisibilityNotifier(gateway.setVisibility);

// GET /users: "online" is read from the cluster (every instance), not from memory.
setPresenceReader(gateway.onlineAmong);

// ---------- Graceful shutdown ----------
let shuttingDown = false;

async function shutdown(signal) {
  if (shuttingDown) return;                    // second Ctrl+C: ignore, timer below handles it
  shuttingDown = true;
  console.log(`${signal} received: shutting down`);

  // Safety net: never hang forever (Docker sends SIGKILL after 10 s anyway).
  setTimeout(() => { console.error('forced exit'); process.exit(1); }, 10_000).unref();

  try {
    await gateway.close();                                  // WebSockets first (they hold HTTP sockets)
    await new Promise((resolve) => server.close(resolve));  // waits for in-flight requests
    await cluster.stop();                                   // leave the cluster (presence already released)
    await closeSharedRedis();
    await pool.end();                                       // then the database
    process.exit(0);
  } catch (err) {
    console.error('shutdown error:', err);
    process.exit(1);
  }
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

// A bug that escapes every try/catch: log it and stop. Docker's restart
// policy brings the server back in a clean state, which is safer than
// continuing with unknown state.
process.on('unhandledRejection', (err) => {
  console.error('unhandledRejection:', err);
  shutdown('unhandledRejection');
});
