-- Personal access tokens (kind 3), OAuth access tokens (kind 4), and OAuth
-- refresh tokens (kind 5) are sessions too. SQLite can't change a CHECK
-- constraint, so this rebuilds auth_sessions with SQLite's 12-step
-- procedure. Migrate runs with foreign keys off and checks them before it
-- commits, so dropping the old table cascades to nothing.
CREATE TABLE auth_sessions_new (
  id                        TEXT PRIMARY KEY,
  kind                      INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 5),
  user_id                   TEXT NOT NULL,
  agent_id                  TEXT REFERENCES auth_agents (id),
  parent_id                 TEXT REFERENCES auth_sessions (id) ON DELETE CASCADE,
  depth                     INTEGER NOT NULL,
  scopes                    TEXT NOT NULL,
  created_at                INTEGER NOT NULL,
  authenticated_at          INTEGER NOT NULL,
  last_seen_at              INTEGER NOT NULL,
  idle_timeout_us           INTEGER NOT NULL,
  expires_at                INTEGER NOT NULL,
  revoked_at                INTEGER,
  current_hash              BLOB NOT NULL CHECK (length(current_hash) = 32),
  previous_hash             BLOB CHECK (previous_hash IS NULL OR length(previous_hash) = 32),
  previous_valid_until      INTEGER,
  methods                   TEXT NOT NULL DEFAULT '[]',
  previous_authenticated_at INTEGER,
  previous_methods          TEXT NOT NULL DEFAULT '[]',
  -- The name of a personal access token, and the client of an OAuth token.
  name                      TEXT NOT NULL DEFAULT '',
  client                    TEXT NOT NULL DEFAULT ''
) STRICT;

INSERT INTO auth_sessions_new (
  id, kind, user_id, agent_id, parent_id, depth, scopes, created_at, authenticated_at, last_seen_at,
  idle_timeout_us, expires_at, revoked_at, current_hash, previous_hash, previous_valid_until, methods,
  previous_authenticated_at, previous_methods)
SELECT
  id, kind, user_id, agent_id, parent_id, depth, scopes, created_at, authenticated_at, last_seen_at,
  idle_timeout_us, expires_at, revoked_at, current_hash, previous_hash, previous_valid_until, methods,
  previous_authenticated_at, previous_methods
FROM auth_sessions;

DROP TABLE auth_sessions;
ALTER TABLE auth_sessions_new RENAME TO auth_sessions;

CREATE INDEX auth_sessions_parent  ON auth_sessions (parent_id);
CREATE INDEX auth_sessions_user    ON auth_sessions (user_id, created_at, id);
CREATE INDEX auth_sessions_agent   ON auth_sessions (agent_id) WHERE agent_id IS NOT NULL;
CREATE INDEX auth_sessions_expires ON auth_sessions (expires_at);

-- OAuth device codes (RFC 8628) between the device's request and the
-- human's decision. Only hashes of the device and user codes are stored.
CREATE TABLE auth_device_codes (
  device_hash      BLOB PRIMARY KEY CHECK (length(device_hash) = 32),
  user_hash        BLOB NOT NULL UNIQUE CHECK (length(user_hash) = 32),
  client           TEXT NOT NULL,
  scopes           TEXT NOT NULL,
  requester        TEXT NOT NULL,
  created_at       INTEGER NOT NULL,
  expires_at       INTEGER NOT NULL,
  interval_us      INTEGER NOT NULL,
  last_polled_at   INTEGER,
  state            INTEGER NOT NULL CHECK (state BETWEEN 1 AND 3),
  decided_at       INTEGER,
  user_id          TEXT NOT NULL DEFAULT '',
  session_id       TEXT NOT NULL DEFAULT '',
  granted          TEXT NOT NULL DEFAULT '[]',
  authenticated_at INTEGER,
  methods          TEXT NOT NULL DEFAULT '[]'
) STRICT, WITHOUT ROWID;

CREATE INDEX auth_device_codes_expires ON auth_device_codes (expires_at);
