-- The webhook cursor: the audit chain position of the last event
-- delivered to webhooks.url, and the state of the delivery that is
-- failing, if any. One row; the first delivery creates it at the chain
-- head, so turning webhooks on doesn't replay the past. Times are Unix
-- microseconds.
CREATE TABLE auth_server_webhook_cursor (
	id            INTEGER PRIMARY KEY CHECK (id = 1),
	pos           INTEGER NOT NULL,
	attempts      INTEGER NOT NULL DEFAULT 0,
	next_at       INTEGER,
	failing_since INTEGER
) STRICT;
