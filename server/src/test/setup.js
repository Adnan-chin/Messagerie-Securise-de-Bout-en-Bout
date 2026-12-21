// test/setup.js
// -----------------------------------------------------------------------------
// Loaded BEFORE any test file (node --import ./test/setup.js), in every test
// process. Sets the environment the modules read at import time.
// Done here rather than in the npm script ("RATE_LIMIT_OFF=1 node ...")
// because that syntax doesn't work in Windows cmd / PowerShell.
// -----------------------------------------------------------------------------

// Tests send many requests from 127.0.0.1 in a few seconds: without this the
// per-IP limits (e.g. 5 registrations / hour) would return 429 and hide the
// behaviour under test. index.js refuses this flag in production.
process.env.RATE_LIMIT_OFF = '1';

// Integration tests use TEST_DATABASE_URL (a throwaway database), never the
// real DATABASE_URL. db/db.js reads DATABASE_URL, so point it there.
// Without TEST_DATABASE_URL, point at a port where nothing listens: the
// tests that need a database skip themselves, and the others can NEVER touch
// your real data by accident (dotenv does not override a variable that is
// already set, so .env's DATABASE_URL is ignored).
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL
  || 'postgresql://nobody:nothing@127.0.0.1:1/none';

// Keep test output readable.
process.env.NODE_ENV ??= 'test';

// ADDED: lib/otp.js refuses to load without OTP_PEPPER (>= 32 chars), and
// routes/auth.js imports it, so every test that builds the app needs one.
// Test-only value: real deployments set their own random secret in .env.
process.env.OTP_PEPPER ??= 'test-only-pepper-not-secret-0123456789abcdef';
