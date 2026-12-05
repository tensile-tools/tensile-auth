-- How a session was authenticated, and the authentication time that the
-- previous token keeps during its grace window after a step-up.
ALTER TABLE auth_sessions ADD COLUMN methods TEXT NOT NULL DEFAULT '[]';
ALTER TABLE auth_sessions ADD COLUMN previous_authenticated_at INTEGER;
ALTER TABLE auth_sessions ADD COLUMN previous_methods TEXT NOT NULL DEFAULT '[]';

ALTER TABLE auth_events ADD COLUMN factor TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_events ADD COLUMN methods TEXT NOT NULL DEFAULT '[]';
CREATE INDEX auth_events_user_kind ON auth_events (user_id, kind, seq);
