// app.js
// -----------------------------------------------------------------------------
// Builds the Express application WITHOUT starting it.
//
// Kept separate from index.js so the tests can create the app and start it
// on a random port (server.listen(0)) without touching port 4040, and close
// it at the end of each test file.
// -----------------------------------------------------------------------------
import express from 'express';
import helmet from 'helmet';
import authRouter from './routes/auth.js';
import healthRouter from './routes/health.js';
import usersRouter from './routes/users.js';
import messagesRouter from './routes/messages.js';

export function createApp() {
  const app = express();

  // Behind a reverse proxy (Caddy, Traefik, nginx...), the real client IP is in
  // X-Forwarded-For. Without this, rate limits would count every user as the
  // proxy's IP. Set TRUST_PROXY=1 only when such a proxy really exists:
  // otherwise any client could fake its IP with that header.
  // FIXED: Number('true') is NaN, which silently disabled the setting. A number
  // is the count of proxy hops; any other value (e.g. "loopback") goes to Express
  // as is. Plain "true" would trust every X-Forwarded-For hop: treat it as 1 hop.
  if (process.env.TRUST_PROXY) {
    const raw = process.env.TRUST_PROXY.trim();
    app.set('trust proxy', /^\d+$/.test(raw) ? Number(raw) : raw.toLowerCase() === 'true' ? 1 : raw);
  }

  // Security headers (CSP, X-Content-Type-Options, HSTS, frameguard...).
  // helmet() also removes X-Powered-By.
  app.use(helmet());

  // NO global express.json() here, on purpose: each router installs its own
  // parser with its own size limit (16 KB for /auth, 128 KB for /messages).
  // A global parser would run first, with a 100 KB default limit, and
  // /messages would parse bodies BEFORE checking the token.

  app.get('/', (req, res) => {
    res.type('text/plain').send('Secure messaging API');
  });

  app.use('/auth', authRouter);
  app.use('/health', healthRouter);
  app.use('/users', usersRouter);
  app.use('/messages', messagesRouter);

  // ---------- 404 for any other route ----------
  app.use((req, res) => {
    res.status(404).json({ error: 'not_found', message: 'route not found' });
  });

  // ---------- Central error handler ----------
  // Reached by: invalid JSON (400), body too large (413), and any error
  // thrown in a route (Express 5 forwards rejected promises here).
  // Errors from body-parser carry a status and expose=true: their message is
  // safe ("request entity too large"). Anything else is a bug: log it, answer
  // a generic 500, never leak the stack or a SQL error.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    const status = Number.isInteger(err.status) && err.status >= 400 && err.status < 500
      ? err.status : 500;
    if (status === 500) console.error('unhandled error:', err);
    if (res.headersSent) return;               // too late to send JSON
    res.status(status).json(
      status === 500
        ? { error: 'server_error' }
        : { error: 'invalid_input', message: err.expose ? err.message : 'bad request' }
    );
  });

  return app;
}

export default createApp;
