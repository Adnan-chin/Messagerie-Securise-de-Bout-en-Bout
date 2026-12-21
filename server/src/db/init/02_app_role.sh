#!/bin/sh
# db/init/02_app_role.sh
# =============================================================================
# Runs right after 01_schema.sql, on the FIRST start of the database only.
# Creates the least-privilege role (APP_DB_USER, app_ecc by default) used by the Node server.
#
# Values come from .env (passed to the db container by docker-compose.yml):
#   APP_DB_USER      e.g. app_ecc
#   APP_DB_PASSWORD  long random password, different from POSTGRES_PASSWORD
#
# The values are passed to psql as VARIABLES (-v), and the SQL uses
# :"app_user" / :'app_password', which psql quotes correctly. They are never
# pasted into the SQL text, so a quote in the password can't break the
# statement or inject SQL.
#
# Same statements as db/create_app_role.sql (for existing databases).
# This file MUST keep LF line endings (see .gitattributes): with Windows CRLF
# the shell fails with "$'\r': command not found".
# =============================================================================
# Only -e, NOT -u: when the file is not executable (common after a Windows
# checkout) the postgres entrypoint SOURCES it, and -u would then leak into
# the entrypoint's own script and break it on its unset variables.
set -e

: "${APP_DB_USER:?APP_DB_USER must be set in .env}"
: "${APP_DB_PASSWORD:?APP_DB_PASSWORD must be set in .env}"

psql -v ON_ERROR_STOP=1 \
     --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v app_user="$APP_DB_USER" \
     -v app_password="$APP_DB_PASSWORD" \
     -v db_name="$POSTGRES_DB" <<'SQL'
SELECT format(
  'CREATE ROLE %I WITH LOGIN PASSWORD %L
     NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
     CONNECTION LIMIT 20',
  :'app_user', :'app_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user')
\gexec
ALTER ROLE :"app_user" SET statement_timeout = '10s';
ALTER ROLE :"app_user" SET idle_in_transaction_session_timeout = '30s';

REVOKE ALL ON DATABASE :"db_name" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db_name" TO :"app_user";
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO :"app_user";

GRANT SELECT, INSERT                 ON users           TO :"app_user";
GRANT SELECT, INSERT, DELETE         ON auth_challenges TO :"app_user";
GRANT UPDATE (used)                  ON auth_challenges TO :"app_user";
GRANT SELECT, INSERT, DELETE         ON messages        TO :"app_user";
GRANT SELECT, INSERT, DELETE         ON refresh_tokens  TO :"app_user";
GRANT UPDATE (used_at)               ON refresh_tokens  TO :"app_user";
GRANT USAGE ON SEQUENCE users_id_seq, messages_id_seq   TO :"app_user";

-- ADDED: PATCH /users/me/visibility (is_public), email confirmation
-- (email_verified) and key recovery (key columns + key_version). UPDATE is
-- limited to these columns: username and created_at stay read-only. `email` is
-- updatable since PUT /auth/email (recovery email set/changed after login).
GRANT UPDATE (is_public, email, email_verified, sign_pub, x25519_pub, kem_pub,
              bundle_sig, key_version, keys_updated_at) ON users TO :"app_user";
-- ADDED: one-time codes (issue = INSERT ... ON CONFLICT DO UPDATE, check =
-- SELECT ... FOR UPDATE + UPDATE, cleanup = DELETE).
GRANT SELECT, INSERT, UPDATE, DELETE ON email_otps       TO :"app_user";
GRANT USAGE ON SEQUENCE email_otps_id_seq               TO :"app_user";
SQL

echo "02_app_role.sh: role $APP_DB_USER ready"
