-- Personal access tokens (kind 3), OAuth access tokens (kind 4), and OAuth
-- refresh tokens (kind 5) are sessions too.
ALTER TABLE auth_sessions DROP CONSTRAINT auth_sessions_kind_check;
ALTER TABLE auth_sessions ADD CONSTRAINT auth_sessions_kind_check CHECK (kind BETWEEN 1 AND 5);
-- The name of a personal access token, and the client of an OAuth token.
ALTER TABLE auth_sessions ADD COLUMN name text NOT NULL DEFAULT '';
ALTER TABLE auth_sessions ADD COLUMN client text NOT NULL DEFAULT '';

-- OAuth device codes (RFC 8628) between the device's request and the
-- human's decision. Only hashes of the device and user codes are stored.
CREATE TABLE auth_device_codes (
  device_hash      bytea PRIMARY KEY CHECK (length(device_hash) = 32),
  user_hash        bytea NOT NULL UNIQUE CHECK (length(user_hash) = 32),
  client           text NOT NULL,
  scopes           text[] NOT NULL,
  requester        text NOT NULL,
  created_at       timestamptz NOT NULL,
  expires_at       timestamptz NOT NULL,
  interval_us      bigint NOT NULL,
  last_polled_at   timestamptz,
  state            smallint NOT NULL CHECK (state BETWEEN 1 AND 3),
  decided_at       timestamptz,
  user_id          text NOT NULL DEFAULT '',
  session_id       text NOT NULL DEFAULT '',
  granted          text[] NOT NULL DEFAULT '{}',
  authenticated_at timestamptz,
  methods          text[] NOT NULL DEFAULT '{}'
);

CREATE INDEX auth_device_codes_expires ON auth_device_codes (expires_at);
