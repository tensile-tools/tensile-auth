-- Agents that signed themselves up. owner_id is '' until a human claims
-- the agent, matching user_id on its sessions. claimed_type is a
-- self-reported label; type_verified is true only when a verifier
-- accepted it.
ALTER TABLE auth_agents ADD COLUMN claimed_type text NOT NULL DEFAULT '';
ALTER TABLE auth_agents ADD COLUMN type_verified boolean NOT NULL DEFAULT false;
ALTER TABLE auth_agents ADD COLUMN claim_by timestamptz;
ALTER TABLE auth_agents ADD COLUMN claimed_at timestamptz;
-- The claim state, deleted when the agent is claimed.
ALTER TABLE auth_agents ADD COLUMN claim_code_hash bytea
  CHECK (claim_code_hash IS NULL OR length(claim_code_hash) = 32);
ALTER TABLE auth_agents ADD COLUMN pickup_hash bytea
  CHECK (pickup_hash IS NULL OR length(pickup_hash) = 32);
CREATE UNIQUE INDEX auth_agents_claim_code ON auth_agents (claim_code_hash) WHERE claim_code_hash IS NOT NULL;
CREATE INDEX auth_agents_unclaimed ON auth_agents (claim_by, id) WHERE owner_id = '';
