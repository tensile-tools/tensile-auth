-- Leaked tokens: where the secret scanner found the token.
ALTER TABLE auth_events ADD COLUMN source TEXT NOT NULL DEFAULT '';
