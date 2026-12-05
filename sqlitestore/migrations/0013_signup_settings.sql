-- Structured detail for some audit events, and the runtime signup
-- override that narrows the code signup policy (auth.SignupOverride).
ALTER TABLE auth_events ADD COLUMN detail TEXT NOT NULL DEFAULT '';

CREATE TABLE auth_signup_settings (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  version    INTEGER NOT NULL,
  override   TEXT NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;
