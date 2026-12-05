-- Failed attempts: the operation, why it failed, and who tried.
ALTER TABLE auth_events ADD COLUMN action TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_events ADD COLUMN reason TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_events ADD COLUMN client TEXT NOT NULL DEFAULT '';
-- For summaries of failed attempts: the last attempt counted.
ALTER TABLE auth_events ADD COLUMN until_at INTEGER;
CREATE INDEX auth_events_client ON auth_events (client, seq) WHERE client <> '';
