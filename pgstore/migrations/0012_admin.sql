-- Who made a change on someone else's behalf, such as an administrator.
ALTER TABLE auth_events ADD COLUMN actor_user text NOT NULL DEFAULT '';
ALTER TABLE auth_events ADD COLUMN actor_agent text NOT NULL DEFAULT '';
ALTER TABLE auth_events ADD COLUMN actor_session text NOT NULL DEFAULT '';
CREATE INDEX auth_events_agent ON auth_events (agent_id, seq) WHERE agent_id <> '';
CREATE INDEX auth_events_actor ON auth_events (actor_user, seq) WHERE actor_user <> '';
-- Listing users and agents by owner.
CREATE INDEX auth_agents_owner ON auth_agents (owner_id, id);
