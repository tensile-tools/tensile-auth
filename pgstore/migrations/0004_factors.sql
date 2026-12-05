-- Ceremony state between the begin and finish steps of a sign-in or
-- enrolment. The ID is the SHA-256 of the challenge.
CREATE TABLE auth_ceremonies (
  id         bytea PRIMARY KEY,
  kind       text NOT NULL,
  user_id    text NOT NULL,
  binding    text NOT NULL,
  data       bytea NOT NULL,
  expires_at timestamptz NOT NULL
);

CREATE INDEX auth_ceremonies_expires ON auth_ceremonies (expires_at);

-- Passkey user handles: random bytes, never the user ID itself.
CREATE TABLE auth_user_handles (
  user_id text PRIMARY KEY,
  handle  bytea NOT NULL UNIQUE
);

CREATE TABLE auth_credentials (
  id              bytea PRIMARY KEY,
  user_id         text NOT NULL,
  name            text NOT NULL,
  sign_count      bigint NOT NULL,
  backup_eligible boolean NOT NULL,
  backup_state    boolean NOT NULL,
  prf             boolean NOT NULL,
  created_at      timestamptz NOT NULL,
  last_used_at    timestamptz NOT NULL,
  clone_warned_at timestamptz,
  data            bytea NOT NULL
);

CREATE INDEX auth_credentials_user ON auth_credentials (user_id, created_at);
