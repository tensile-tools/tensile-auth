-- Keys the server keeps, each sealed under the master key. The row with
-- kind 'check' is the key-check value: a master key that can't open it
-- stops the server.
CREATE TABLE auth_server_keys (
	kind       text        NOT NULL,
	id         text        NOT NULL,
	sealed     bytea       NOT NULL,
	created_at timestamptz NOT NULL,
	-- When the key becomes the one that seals or signs. A key published
	-- ahead of use has a time in the future.
	active_at  timestamptz NOT NULL,
	-- When the key stops verifying. NULL until a rotation retires it.
	retired_at timestamptz,
	PRIMARY KEY (kind, id)
);
