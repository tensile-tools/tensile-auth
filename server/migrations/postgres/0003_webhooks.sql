-- The webhook cursor: the audit chain position of the last event
-- delivered to webhooks.url, and the state of the delivery that is
-- failing, if any. One row; the first delivery creates it at the chain
-- head, so turning webhooks on doesn't replay the past.
CREATE TABLE auth_server_webhook_cursor (
	id            integer     PRIMARY KEY CHECK (id = 1),
	pos           bigint      NOT NULL,
	attempts      integer     NOT NULL DEFAULT 0,
	next_at       timestamptz,
	failing_since timestamptz
);
