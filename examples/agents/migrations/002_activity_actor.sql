-- Who did each activity entry. person_id is the person, or the person an
-- agent acts for; agent_id is set when an agent did it. agent_name keeps
-- the agent's name at that moment, so the feed reads the same after the
-- agent is revoked. approved_by is the person who approved the agent's
-- action with a passkey, for an action that needs approval.
ALTER TABLE activity ADD COLUMN agent_id TEXT;
ALTER TABLE activity ADD COLUMN agent_name TEXT;
ALTER TABLE activity ADD COLUMN approved_by INTEGER REFERENCES persons(id) ON DELETE SET NULL;
