-- db/init/01_schema.sql
-- =============================================================================
-- Database schema (guide §1.4). Run automatically by the postgres image.
--
-- HOW IT RUNS
--   docker-compose.yml mounts the whole db/init/ folder on
--   /docker-entrypoint-initdb.d/. The postgres image executes its files in
--   alphabetical order (01_schema.sql, then 02_app_role.sh), as the
--   POSTGRES_USER, inside POSTGRES_DB.
--
--   ONLY ON FIRST START, i.e. when the pgdata volume is empty. After editing
--   this file you must reset the volume (THIS DELETES ALL DATA):
--       docker compose down -v && docker compose up -d --build
--
-- DESIGN RULES
--   * Every key and signature has a fixed size: CHECK (octet_length(...))
--     makes the database refuse a wrong size even if a route forgets to check.
--   * The username rule is the same as lib/validation.js: ^[a-z0-9_]{3,20}$.
--   * The server stores only PUBLIC keys and CIPHERTEXTS. No plaintext, no
--     private key, no password exists in this database.
--   * The only personal data is the optional recovery email (Law 09-08):
--     used only to send one-time codes, never returned by /users endpoints.
--   * One-time codes are stored as HMAC-SHA256 (with OTP_PEPPER), never in clear.
-- =============================================================================

BEGIN;

-- ---------- users: public key directory ----------------------------------
-- is_public = TRUE : listed in GET /users and found by prefix search.
-- is_public = FALSE: found only by exact username (GET /users?q=<name>,
--                    GET /users/:username).
-- key_version is bumped by /auth/recovery/complete: clients that pinned an
-- older sign_pub must warn that this contact's identity key changed.
CREATE TABLE users (
  id               SERIAL PRIMARY KEY,
  username         TEXT   NOT NULL UNIQUE
                   CHECK (username ~ '^[a-z0-9_]{3,20}$'),
  sign_pub         BYTEA  NOT NULL CHECK (octet_length(sign_pub)   = 32),    -- Ed25519 identity key
  x25519_pub       BYTEA  NOT NULL CHECK (octet_length(x25519_pub) = 32),    -- X25519 static key
  kem_pub          BYTEA  NOT NULL CHECK (octet_length(kem_pub)    = 1184),  -- ML-KEM-768 encapsulation key
  bundle_sig       BYTEA  NOT NULL CHECK (octet_length(bundle_sig) = 64),    -- Ed25519 over len-prefixed
                                                                             -- ("bundle-v1", username, x25519_pub, kem_pub)
  is_public        BOOLEAN NOT NULL DEFAULT TRUE,
  email            TEXT
                   CHECK (email IS NULL OR (length(email) <= 254 AND email = lower(email))),
  email_verified   BOOLEAN NOT NULL DEFAULT FALSE,
  key_version      INT     NOT NULL DEFAULT 1 CHECK (key_version >= 1),
  keys_updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),

  -- A verified flag without an email makes no sense.
  CONSTRAINT users_verified_needs_email CHECK (NOT email_verified OR email IS NOT NULL)
);

-- GET /users?q=abc: prefix search (LIKE 'abc%') over PUBLIC users only.
-- Exact-name lookups use the UNIQUE index on username.
CREATE INDEX users_public_username_prefix_idx
  ON users (username text_pattern_ops)
  WHERE is_public;

-- ---------- auth_challenges: single-use login nonces (guide §2.1) ----------
-- Keyed by username, with NO foreign key: challenges are also issued for
-- unknown usernames so /auth/challenge doesn't reveal who exists.
-- Consumed atomically by /auth/verify:
--   UPDATE ... SET used = TRUE WHERE nonce = $1 AND used = FALSE AND expires_at > now()
-- /auth/recovery/complete also burns every pending challenge of the username.
CREATE TABLE auth_challenges (
  nonce       BYTEA PRIMARY KEY CHECK (octet_length(nonce) = 32),
  username    TEXT  NOT NULL    CHECK (username ~ '^[a-z0-9_]{3,20}$'),
  expires_at  TIMESTAMPTZ NOT NULL,
  used        BOOLEAN NOT NULL DEFAULT FALSE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- The cleanup job deletes by expiry every minute.
CREATE INDEX auth_challenges_expires_at_idx ON auth_challenges (expires_at);
-- Recovery: "burn all pending challenges of this username".
CREATE INDEX auth_challenges_username_idx   ON auth_challenges (username) WHERE NOT used;

-- ---------- email_otps: one-time codes (email confirmation, recovery) ------
-- Code format: 3 letters + 3 digits, shuffled (lib/otp.js).
-- code_hash = HMAC-SHA256(OTP_PEPPER, purpose || user_id || code).
-- 10-min TTL, 5 wrong attempts burn the code, 60 s resend cooldown.
-- At most ONE active (used = FALSE) code per (user, purpose): issueOtp()
-- relies on the partial unique index below for its ON CONFLICT clause.
CREATE TABLE email_otps (
  id          SERIAL PRIMARY KEY,
  user_id     INT         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose     TEXT        NOT NULL CHECK (purpose IN ('verify_email', 'recovery')),
  code_hash   BYTEA       NOT NULL CHECK (octet_length(code_hash) = 32),
  attempts    SMALLINT    NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  used        BOOLEAN     NOT NULL DEFAULT FALSE,
  expires_at  TIMESTAMPTZ NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX email_otps_one_active_idx
  ON email_otps (user_id, purpose)
  WHERE used = FALSE;

-- Cleanup job: delete codes expired for more than a day.
CREATE INDEX email_otps_expires_at_idx ON email_otps (expires_at);

-- ---------- messages: store-and-forward mailbox (guide §4.4, §7.2) ----------
-- Rows are deleted when the receiver acknowledges them, or after 30 days.
CREATE TABLE messages (
  id           BIGSERIAL PRIMARY KEY,
  sender_id    INT   NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  receiver_id  INT   NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  session_id   UUID  NOT NULL,
  epoch        INT   NOT NULL CHECK (epoch   >= 0),  -- key generation (ratchet rotation)
  counter      INT   NOT NULL CHECK (counter >= 0),  -- message number inside the epoch
  header       BYTEA NOT NULL CHECK (octet_length(header) BETWEEN 1 AND 4096),
  nonce        BYTEA NOT NULL CHECK (octet_length(nonce) = 24),             -- XChaCha20 nonce
  ciphertext   BYTEA NOT NULL CHECK (octet_length(ciphertext) BETWEEN 16 AND 65536), -- incl. 16-byte tag
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),

  -- Nobody sends to themselves (also checked in routes/messages.js).
  CONSTRAINT messages_not_self CHECK (sender_id <> receiver_id),

  -- ANTI-REPLAY (guide §6.5, §9.3): one (epoch, counter) per sender and
  -- session, ever. routes/messages.js relies on this constraint for its
  -- "INSERT ... ON CONFLICT (session_id, sender_id, epoch, counter)": without
  -- it Postgres refuses the query (error 42P10) and every send fails.
  CONSTRAINT messages_no_replay UNIQUE (session_id, sender_id, epoch, counter)
);

-- GET /messages: "my messages with id > after, in order".
CREATE INDEX messages_receiver_id_id_idx  ON messages (receiver_id, id);
-- Backlog cap in POST /messages: count per (receiver, sender).
CREATE INDEX messages_receiver_sender_idx ON messages (receiver_id, sender_id);
-- Retention job: delete by age.
CREATE INDEX messages_created_at_idx      ON messages (created_at);

-- ---------- refresh_tokens -------------------------------------------------
-- Opaque tokens, stored as SHA-256 hashes (a DB leak doesn't give usable
-- tokens), single use. Every token issued from one login shares a family_id.
-- A consumed token is kept with used_at set (not deleted) so a replay can be
-- detected, which revokes the whole family.
-- /auth/recovery/complete revokes every token of the user.
CREATE TABLE refresh_tokens (
  token_hash         BYTEA PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  family_id          UUID NOT NULL,
  user_id            INT  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at         TIMESTAMPTZ NOT NULL,       -- this token
  family_expires_at  TIMESTAMPTZ NOT NULL,       -- absolute limit for the login (30 days)
  used_at            TIMESTAMPTZ,                -- NULL = not yet used
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX refresh_tokens_user_id_idx    ON refresh_tokens (user_id);
CREATE INDEX refresh_tokens_family_id_idx  ON refresh_tokens (family_id);
CREATE INDEX refresh_tokens_expires_at_idx ON refresh_tokens (expires_at);

COMMIT;