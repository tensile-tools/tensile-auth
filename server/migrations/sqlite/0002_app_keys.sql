-- App keys let an app's backend call /v1. Only the SHA-256 of a key is
-- stored, as for every token. Times are Unix microseconds.
CREATE TABLE auth_server_app_keys (
	id         TEXT    PRIMARY KEY,
	name       TEXT    NOT NULL,
	hash       BLOB    NOT NULL UNIQUE,
	created_at INTEGER NOT NULL,
	revoked_at INTEGER
) STRICT;
