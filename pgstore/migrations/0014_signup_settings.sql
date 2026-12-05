-- Structured detail for some audit events, and the runtime signup
-- override that narrows the code signup policy (auth.SignupOverride).
ALTER TABLE auth_events ADD COLUMN detail text NOT NULL DEFAULT '';

CREATE TABLE auth_signup_settings (
  id         smallint PRIMARY KEY CHECK (id = 1),
  version    bigint NOT NULL,
  override   jsonb NOT NULL,
  updated_at timestamptz NOT NULL
);
