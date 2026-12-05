-- Times are Unix microseconds. Scopes are JSON arrays of strings.

CREATE TABLE auth_agents (
  id          TEXT PRIMARY KEY,
  owner_id    TEXT NOT NULL,
  name        TEXT NOT NULL,
  scopes      TEXT NOT NULL DEFAULT '[]',
  created_at  INTEGER NOT NULL,
  disabled_at INTEGER
) STRICT;

CREATE TABLE auth_sessions (
  id                   TEXT PRIMARY KEY,
  kind                 INTEGER NOT NULL CHECK (kind IN (1, 2)),
  user_id              TEXT NOT NULL,
  agent_id             TEXT REFERENCES auth_agents (id),
  parent_id            TEXT REFERENCES auth_sessions (id) ON DELETE CASCADE,
  depth                INTEGER NOT NULL,
  scopes               TEXT NOT NULL,
  created_at           INTEGER NOT NULL,
  authenticated_at     INTEGER NOT NULL,
  last_seen_at         INTEGER NOT NULL,
  idle_timeout_us      INTEGER NOT NULL,
  expires_at           INTEGER NOT NULL,
  revoked_at           INTEGER,
  current_hash         BLOB NOT NULL CHECK (length(current_hash) = 32),
  previous_hash        BLOB CHECK (previous_hash IS NULL OR length(previous_hash) = 32),
  previous_valid_until INTEGER
) STRICT;

CREATE INDEX auth_sessions_parent  ON auth_sessions (parent_id);
CREATE INDEX auth_sessions_user    ON auth_sessions (user_id, created_at, id);
CREATE INDEX auth_sessions_agent   ON auth_sessions (agent_id) WHERE agent_id IS NOT NULL;
CREATE INDEX auth_sessions_expires ON auth_sessions (expires_at);

-- Every token hash a session has ever issued. Rows are only inserted, and
-- are deleted with their session.
CREATE TABLE auth_token_hashes (
  hash       BLOB PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES auth_sessions (id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX auth_token_hashes_session ON auth_token_hashes (session_id);
