-- App keys let an app's backend call /v1. Only the SHA-256 of a key is
-- stored, as for every token.
CREATE TABLE auth_server_app_keys (
	id         text        PRIMARY KEY,
	name       text        NOT NULL,
	hash       bytea       NOT NULL UNIQUE,
	created_at timestamptz NOT NULL,
	revoked_at timestamptz
);
