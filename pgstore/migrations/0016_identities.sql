-- External identities (accounts at identity providers such as Google or
-- GitHub) linked to users. An identity is keyed by its issuer and
-- subject, never by an email address, and belongs to at most one user.
CREATE TABLE auth_identities (
  issuer       text NOT NULL,
  subject      text NOT NULL,
  user_id      text NOT NULL,
  created_at   timestamptz NOT NULL,
  last_used_at timestamptz NOT NULL,
  PRIMARY KEY (issuer, subject)
);

CREATE INDEX auth_identities_user ON auth_identities (user_id, created_at);
