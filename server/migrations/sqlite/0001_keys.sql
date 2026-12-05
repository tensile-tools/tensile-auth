-- Keys the server keeps, each sealed under the master key. The row with
-- kind 'check' is the key-check value: a master key that can't open it
-- stops the server. Times are Unix microseconds.
CREATE TABLE auth_server_keys (
	kind       TEXT    NOT NULL,
	id         TEXT    NOT NULL,
	sealed     BLOB    NOT NULL,
	created_at INTEGER NOT NULL,
	active_at  INTEGER NOT NULL,
	retired_at INTEGER,
	PRIMARY KEY (kind, id)
) STRICT;
