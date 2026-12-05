-- Administrators of the admin API, and single-use invitations to become
-- one. An invitation is stored only as the SHA-256 of its code. Times are
-- Unix microseconds.
CREATE TABLE auth_server_admins (
	user_id    TEXT    PRIMARY KEY,
	granted_at INTEGER NOT NULL,
	granted_by TEXT    NOT NULL
) STRICT;

CREATE TABLE auth_server_admin_invites (
	hash       BLOB    PRIMARY KEY,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	used_at    INTEGER,
	used_by    TEXT
) STRICT;
