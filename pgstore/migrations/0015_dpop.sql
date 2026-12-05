-- The key an agent session is bound to: the RFC 7638 JWK SHA-256
-- thumbprint (jkt) of RFC 9449, or '' for an unbound session.
ALTER TABLE auth_sessions ADD COLUMN key_thumbprint text NOT NULL DEFAULT '';

-- DPoP proof IDs seen by pgstore.ProofReplays, kept until the proofs can
-- no longer be accepted. Each key is the SHA-256 hash of a key thumbprint
-- and a proof ID. The table is unlogged: a crash forgets the IDs, which
-- reopens only proofs still inside their acceptance window.
CREATE UNLOGGED TABLE auth_proof_replays (
  key        bytea PRIMARY KEY CHECK (length(key) = 32),
  expires_at timestamptz NOT NULL
);

CREATE INDEX auth_proof_replays_expires ON auth_proof_replays (expires_at);
