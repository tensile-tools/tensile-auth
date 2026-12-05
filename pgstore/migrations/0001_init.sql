CREATE TABLE auth_agents (
  id          text PRIMARY KEY,
  owner_id    text NOT NULL,
  name        text NOT NULL,
  scopes      text[] NOT NULL DEFAULT '{}',
  created_at  timestamptz NOT NULL,
  disabled_at timestamptz
);

CREATE TABLE auth_sessions (
  id                   text PRIMARY KEY,
  kind                 smallint NOT NULL CHECK (kind IN (1, 2)),
  user_id              text NOT NULL,
  agent_id             text REFERENCES auth_agents (id),
  parent_id            text REFERENCES auth_sessions (id) ON DELETE CASCADE,
  depth                integer NOT NULL,
  scopes               text[] NOT NULL,
  created_at           timestamptz NOT NULL,
  authenticated_at     timestamptz NOT NULL,
  last_seen_at         timestamptz NOT NULL,
  idle_timeout_us      bigint NOT NULL,
  expires_at           timestamptz NOT NULL,
  revoked_at           timestamptz,
  current_hash         bytea NOT NULL CHECK (length(current_hash) = 32),
  previous_hash        bytea CHECK (previous_hash IS NULL OR length(previous_hash) = 32),
  previous_valid_until timestamptz
);

CREATE INDEX auth_sessions_parent  ON auth_sessions (parent_id);
CREATE INDEX auth_sessions_user    ON auth_sessions (user_id, created_at, id);
CREATE INDEX auth_sessions_agent   ON auth_sessions (agent_id) WHERE agent_id IS NOT NULL;
CREATE INDEX auth_sessions_expires ON auth_sessions (expires_at);

-- Every token hash a session has ever issued. Rows are only inserted, and
-- are deleted with their session.
CREATE TABLE auth_token_hashes (
  hash       bytea PRIMARY KEY,
  session_id text NOT NULL REFERENCES auth_sessions (id) ON DELETE CASCADE
);

CREATE INDEX auth_token_hashes_session ON auth_token_hashes (session_id);
