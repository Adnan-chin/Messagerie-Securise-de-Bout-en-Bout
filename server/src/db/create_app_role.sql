-- db/create_app_role.sql
-- =============================================================================
-- Creates the least-privilege role the Node server connects with.
--
-- WHY: until now the app connected as the Postgres superuser. A superuser
-- can DROP tables, read every database, and even run shell commands on the
-- DB host (COPY ... TO PROGRAM). If the server is ever compromised (SQL
-- injection, RCE in a dependency), that is the attacker's power too.
-- The app role (app_ecc by default) can only do what the routes actually need, table by table.
--
-- RUN IT (as the admin user, on an existing database):
--   docker exec -i ecc_db psql -U <POSTGRES_USER> -d app_db \
--     -v ON_ERROR_STOP=1 \
--     -v app_user=app_ecc \
--     -v app_password='<a long random password>' \
--     -v db_name=app_db \
--     < db/create_app_role.sql
--
-- On a FRESH volume you don't need this: db/init/02_app_role.sh runs the same
-- statements automatically with APP_DB_USER / APP_DB_PASSWORD from .env.
-- Keep both files in sync.
--
-- Then in .env:
--   DATABASE_URL=postgresql://app_ecc:<password>@db:5432/app_db
-- =============================================================================

-- ---------- 1. The role ----------
-- LOGIN: can connect. Everything else explicitly OFF.
-- CONNECTION LIMIT: the pool uses 10 (db/db.js); 20 leaves room for a
-- rolling restart without letting a leak exhaust Postgres' 100 slots.
--
-- Idempotent: roles are shared by the whole Postgres cluster, so when you
-- run this file for a second database (e.g. app_db_test) the role already
-- exists. \gexec runs the generated CREATE ROLE only if it is missing.
-- format(%I, %L) quotes the name and the password safely.
-- (An existing role keeps its current password.)
SELECT format(
  'CREATE ROLE %I WITH LOGIN PASSWORD %L
     NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
     CONNECTION LIMIT 20',
  :'app_user', :'app_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user')
\gexec

-- Server-side safety nets for this role only.
ALTER ROLE :"app_user" SET statement_timeout = '10s';
ALTER ROLE :"app_user" SET idle_in_transaction_session_timeout = '30s';

-- ---------- 2. Lock down the defaults ----------
-- By default EVERY role (PUBLIC) may connect to any database. Remove that,
-- then allow only our app role (the admin keeps access as superuser).
REVOKE ALL ON DATABASE :"db_name" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db_name" TO :"app_user";

-- No one but the owner creates objects in public (already the default
-- since PostgreSQL 15, stated here explicitly).
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO :"app_user";

-- ---------- 3. Table privileges: exactly what the code does ----------
-- users: register (INSERT ... ON CONFLICT), lookups (SELECT).
--        No DELETE: no route removes an account.
GRANT SELECT, INSERT ON users TO :"app_user";
-- ADDED: column-limited UPDATE for PATCH /users/me/visibility (is_public),
-- email confirmation (email_verified) and key recovery (keys + key_version).
-- username and created_at stay read-only for the app (email: PUT /auth/email).
GRANT UPDATE (is_public, email, email_verified, sign_pub, x25519_pub, kem_pub,
              bundle_sig, key_version, keys_updated_at) ON users TO :"app_user";

-- ADDED: email_otps: issue (INSERT ... ON CONFLICT DO UPDATE), check
--        (SELECT ... FOR UPDATE, UPDATE attempts/used), cleanup (DELETE).
GRANT SELECT, INSERT, UPDATE, DELETE ON email_otps TO :"app_user";

-- auth_challenges: /challenge inserts, /verify flips "used",
--                  cleanup deletes expired rows.
--                  UPDATE only on the "used" column: the app can never
--                  move a nonce's expiry or change its username.
GRANT SELECT, INSERT, DELETE ON auth_challenges TO :"app_user";
GRANT UPDATE (used) ON auth_challenges TO :"app_user";

-- messages: store (INSERT), fetch (SELECT), ack + retention (DELETE).
--           No UPDATE: a stored ciphertext is never modified.
GRANT SELECT, INSERT, DELETE ON messages TO :"app_user";

-- refresh_tokens: create, rotate (marks used_at; SELECT ... FOR UPDATE
--                 needs an UPDATE privilege), revoke and purge (DELETE).
GRANT SELECT, INSERT, DELETE ON refresh_tokens TO :"app_user";
GRANT UPDATE (used_at) ON refresh_tokens TO :"app_user";

-- SERIAL / BIGSERIAL columns call nextval(): USAGE on the sequences.
GRANT USAGE ON SEQUENCE users_id_seq, messages_id_seq, email_otps_id_seq TO :"app_user"; -- CHANGED: + email_otps_id_seq

-- Not granted on purpose: TRUNCATE, REFERENCES, TRIGGER, CREATE, any DDL.
-- Schema changes are made by the admin role, never by the running server.
