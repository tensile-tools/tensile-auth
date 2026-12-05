-- Leaked tokens: where the secret scanner found the token.
ALTER TABLE auth_events ADD COLUMN source text NOT NULL DEFAULT '';
