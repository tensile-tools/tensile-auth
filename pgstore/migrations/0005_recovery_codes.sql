-- Unused recovery codes, stored as SHA-256 hashes. A code is deleted when
-- it is used.
CREATE TABLE auth_recovery_codes (
  hash    bytea PRIMARY KEY,
  user_id text NOT NULL
);

CREATE INDEX auth_recovery_codes_user ON auth_recovery_codes (user_id);
