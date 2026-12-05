-- The audit log. Rows are appended in the same transaction as the change
-- they describe, and are never updated.
CREATE TABLE auth_events (
  seq        INTEGER PRIMARY KEY AUTOINCREMENT,
  kind       TEXT NOT NULL,
  at         INTEGER NOT NULL,
  user_id    TEXT NOT NULL,
  agent_id   TEXT NOT NULL,
  session_id TEXT NOT NULL,
  parent_id  TEXT NOT NULL,
  count      INTEGER NOT NULL
) STRICT;

CREATE INDEX auth_events_user ON auth_events (user_id, seq);
