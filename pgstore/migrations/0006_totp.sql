-- One TOTP factor per user. The secret is sealed (encrypted) by the totp
-- package; it is never stored in plain text.
CREATE TABLE auth_totp (
  user_id      text PRIMARY KEY,
  sealed       bytea NOT NULL,
  last_step    bigint NOT NULL,
  failures     integer NOT NULL,
  created_at   timestamptz NOT NULL,
  confirmed_at timestamptz,
  disabled_at  timestamptz
);
