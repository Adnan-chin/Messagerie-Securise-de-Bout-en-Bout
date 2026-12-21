-- 002_visibility_and_recovery.sql
-- 1.1  public / private directory listing
-- 1.2  email-verified key reset (recovery)
--
-- For a database created BEFORE these features (users without email /
-- key_version, no email_otps table). A fresh database does not need it:
-- db/init/01_schema.sql already contains everything.
--
-- IDEMPOTENT: every statement is guarded (IF NOT EXISTS / DO blocks), so running
-- it twice, or on an up-to-date database, changes nothing.
--
-- ORDER OF THE MANUAL STEPS (fix-db.ps1 does exactly this, in this order):
--   1. 002_visibility_and_recovery.sql   (this file, as the ADMIN role)
--   2. create_app_role.sql               (the app role: its UPDATE grants name the
--                                         columns created here, so it FAILS with
--                                         « column "email" does not exist » if run first)
--   3. 003_email_update_grant.sql        (GRANT UPDATE (email): already included in
--                                         step 2, kept for databases whose role was
--                                         created by an older version of step 2)
--
--   docker exec -i ecc_db psql -U <POSTGRES_USER> -d <DB_NAME> -v ON_ERROR_STOP=1 \
--     < server/src/db/migrations/002_visibility_and_recovery.sql

BEGIN;

-- ---------- users: new columns ---------------------------------------------
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS is_public       BOOLEAN     NOT NULL DEFAULT TRUE,
  ADD COLUMN IF NOT EXISTS email           TEXT,
  ADD COLUMN IF NOT EXISTS email_verified  BOOLEAN     NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS key_version     INTEGER     NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS keys_updated_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- Constraints (same names and rules as 01_schema.sql), added only when missing.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_email_check') THEN
    ALTER TABLE users ADD CONSTRAINT users_email_check
      CHECK (email IS NULL OR (length(email) <= 254 AND email = lower(email)));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_key_version_check') THEN
    ALTER TABLE users ADD CONSTRAINT users_key_version_check CHECK (key_version >= 1);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_verified_needs_email') THEN
    ALTER TABLE users ADD CONSTRAINT users_verified_needs_email
      CHECK (NOT email_verified OR email IS NOT NULL);
  END IF;
END $$;

-- The signed bundle is "bundle-v1" || username || x25519_pub || kem_pub
-- (length-prefixed parts), see bundleMessage() in routes/auth.js.
COMMENT ON COLUMN users.bundle_sig IS
  'Ed25519 over len-prefixed ("bundle-v1", username, x25519_pub, kem_pub)';

-- Prefix search over PUBLIC users only (LIKE 'abc%').
CREATE INDEX IF NOT EXISTS users_public_username_prefix_idx
  ON users (username text_pattern_ops)
  WHERE is_public;

-- ---------- email_otps -------------------------------------------------------
-- One active code per (user, purpose). Only an HMAC of the code is stored.
CREATE TABLE IF NOT EXISTS email_otps (
  id          SERIAL PRIMARY KEY,
  user_id     INTEGER     NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose     TEXT        NOT NULL CHECK (purpose IN ('verify_email', 'recovery')),
  code_hash   BYTEA       NOT NULL CHECK (octet_length(code_hash) = 32),
  attempts    SMALLINT    NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  used        BOOLEAN     NOT NULL DEFAULT FALSE,
  expires_at  TIMESTAMPTZ NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS email_otps_one_active_idx
  ON email_otps (user_id, purpose)
  WHERE used = FALSE;

CREATE INDEX IF NOT EXISTS email_otps_expires_at_idx ON email_otps (expires_at);

COMMIT;
