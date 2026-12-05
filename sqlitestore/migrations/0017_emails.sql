-- The address each user signs in with, and password hashes. An address
-- belongs to at most one user, and a user has at most one address. The
-- hash is a PHC string; the library never stores a password. Times are
-- microseconds since the Unix epoch, as in the other tables.
CREATE TABLE auth_emails (
  email       TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL UNIQUE,
  address     TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  verified_at INTEGER
) STRICT, WITHOUT ROWID;

CREATE TABLE auth_passwords (
  user_id    TEXT PRIMARY KEY,
  hash       TEXT NOT NULL,
  version    INTEGER NOT NULL,
  changed_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
