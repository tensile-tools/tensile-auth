-- What a person sees about each session: a device label such as "Chrome
-- on macOS", the user agent it came from, and when its token was last
-- issued, for rotation on an interval.
ALTER TABLE auth_sessions ADD COLUMN device TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_sessions ADD COLUMN user_agent TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_sessions ADD COLUMN rotated_at INTEGER;
