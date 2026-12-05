-- Ceremony state between the begin and finish steps of a sign-in or
-- enrolment. The ID is the SHA-256 of the challenge.
CREATE TABLE auth_ceremonies (
  id         BLOB PRIMARY KEY,
  kind       TEXT NOT NULL,
  user_id    TEXT NOT NULL,
  binding    TEXT NOT NULL,
  data       BLOB NOT NULL,
  expires_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE INDEX auth_ceremonies_expires ON auth_ceremonies (expires_at);

-- Passkey user handles: random bytes, never the user ID itself.
CREATE TABLE auth_user_handles (
  user_id TEXT PRIMARY KEY,
  handle  BLOB NOT NULL UNIQUE
) STRICT;

CREATE TABLE auth_credentials (
  id              BLOB PRIMARY KEY,
  user_id         TEXT NOT NULL,
  name            TEXT NOT NULL,
  sign_count      INTEGER NOT NULL,
  backup_eligible INTEGER NOT NULL,
  backup_state    INTEGER NOT NULL,
  prf             INTEGER NOT NULL,
  created_at      INTEGER NOT NULL,
  last_used_at    INTEGER NOT NULL,
  clone_warned_at INTEGER,
  data            BLOB NOT NULL
) STRICT, WITHOUT ROWID;

CREATE INDEX auth_credentials_user ON auth_credentials (user_id, created_at);
