-- Agents that signed themselves up. owner_id is '' until a human claims
-- the agent, matching user_id on its sessions. claimed_type is a
-- self-reported label; type_verified is 1 only when a verifier accepted it.
ALTER TABLE auth_agents ADD COLUMN claimed_type TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_agents ADD COLUMN type_verified INTEGER NOT NULL DEFAULT 0 CHECK (type_verified IN (0, 1));
ALTER TABLE auth_agents ADD COLUMN claim_by INTEGER;
ALTER TABLE auth_agents ADD COLUMN claimed_at INTEGER;
-- The claim state, deleted when the agent is claimed.
ALTER TABLE auth_agents ADD COLUMN claim_code_hash BLOB
  CHECK (claim_code_hash IS NULL OR length(claim_code_hash) = 32);
ALTER TABLE auth_agents ADD COLUMN pickup_hash BLOB
  CHECK (pickup_hash IS NULL OR length(pickup_hash) = 32);
CREATE UNIQUE INDEX auth_agents_claim_code ON auth_agents (claim_code_hash) WHERE claim_code_hash IS NOT NULL;
CREATE INDEX auth_agents_unclaimed ON auth_agents (claim_by, id) WHERE owner_id = '';
