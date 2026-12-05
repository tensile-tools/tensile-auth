-- The address each user signs in with, and password hashes. An address
-- belongs to at most one user, and a user has at most one address. The
-- hash is a PHC string; the library never stores a password.
CREATE TABLE auth_emails (
  email       text PRIMARY KEY,
  user_id     text NOT NULL UNIQUE,
  address     text NOT NULL,
  created_at  timestamptz NOT NULL,
  verified_at timestamptz
);

CREATE TABLE auth_passwords (
  user_id    text PRIMARY KEY,
  hash       text NOT NULL,
  version    bigint NOT NULL,
  changed_at timestamptz NOT NULL
);
