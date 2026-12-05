-- The key an agent session is bound to: the RFC 7638 JWK SHA-256
-- thumbprint (jkt) of RFC 9449, or '' for an unbound session.
ALTER TABLE auth_sessions ADD COLUMN key_thumbprint TEXT NOT NULL DEFAULT '';
