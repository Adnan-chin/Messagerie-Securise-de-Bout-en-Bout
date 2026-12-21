// db/db.js
// -----------------------------------------------------------------------------
// One shared PostgreSQL connection pool for the whole server.
//
// DATABASE_URL must use the APPLICATION role (app_ecc, APP_DB_USER in .env), not the Postgres
// superuser: if the server is ever compromised, the attacker can only read
// and write the application tables, not drop them or read other databases.
// See db/02_app_role.sh and db/create_app_role.sql.
// -----------------------------------------------------------------------------
import pg from 'pg';
import 'dotenv/config';

export const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  max: 10,                          // concurrent connections (Postgres default limit is 100)
  idleTimeoutMillis: 30_000,        // release idle connections
  connectionTimeoutMillis: 5_000,   // fail fast instead of hanging when the DB is down
  // A runaway query can't block a connection forever. Postgres cancels it
  // server-side after 10 s.
  statement_timeout: 10_000,
});

// An idle client can lose its connection (DB restart). Without this listener
// the 'error' event would crash the whole process.
pool.on('error', (err) => {
  console.error('Unexpected Postgres error on an idle client:', err.message);
});

export default pool;
