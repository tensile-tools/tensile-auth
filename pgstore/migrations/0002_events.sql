-- The audit log. Rows are appended in the same transaction as the change
-- they describe, and are never updated.
CREATE TABLE auth_events (
  seq        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  kind       text NOT NULL,
  at         timestamptz NOT NULL,
  user_id    text NOT NULL,
  agent_id   text NOT NULL,
  session_id text NOT NULL,
  parent_id  text NOT NULL,
  count      integer NOT NULL
);

CREATE INDEX auth_events_user ON auth_events (user_id, seq);
