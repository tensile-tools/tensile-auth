-- How a session was authenticated, and the authentication time that the
-- previous token keeps during its grace window after a step-up.
ALTER TABLE auth_sessions ADD COLUMN methods text[] NOT NULL DEFAULT '{}';
ALTER TABLE auth_sessions ADD COLUMN previous_authenticated_at timestamptz;
ALTER TABLE auth_sessions ADD COLUMN previous_methods text[] NOT NULL DEFAULT '{}';

ALTER TABLE auth_events ADD COLUMN factor text NOT NULL DEFAULT '';
ALTER TABLE auth_events ADD COLUMN methods text[] NOT NULL DEFAULT '{}';
CREATE INDEX auth_events_user_kind ON auth_events (user_id, kind, seq);
