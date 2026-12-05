-- One TOTP factor per user. The secret is sealed (encrypted) by the totp
-- package; it is never stored in plain text.
CREATE TABLE auth_totp (
  user_id      TEXT PRIMARY KEY,
  sealed       BLOB NOT NULL,
  last_step    INTEGER NOT NULL,
  failures     INTEGER NOT NULL,
  created_at   INTEGER NOT NULL,
  confirmed_at INTEGER,
  disabled_at  INTEGER
) STRICT;
