-- Administrators of the admin API, and single-use invitations to become
-- one. An invitation is stored only as the SHA-256 of its code.
CREATE TABLE auth_server_admins (
	user_id    text        PRIMARY KEY,
	granted_at timestamptz NOT NULL,
	granted_by text        NOT NULL
);

CREATE TABLE auth_server_admin_invites (
	hash       bytea       PRIMARY KEY,
	created_at timestamptz NOT NULL,
	expires_at timestamptz NOT NULL,
	used_at    timestamptz,
	used_by    text
);
