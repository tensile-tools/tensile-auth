-- External identities (accounts at identity providers such as Google or
-- GitHub) linked to users. An identity is keyed by its issuer and
-- subject, never by an email address, and belongs to at most one user.
CREATE TABLE auth_identities (
  issuer       TEXT NOT NULL,
  subject      TEXT NOT NULL,
  user_id      TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL,
  PRIMARY KEY (issuer, subject)
) STRICT, WITHOUT ROWID;

CREATE INDEX auth_identities_user ON auth_identities (user_id, created_at);
