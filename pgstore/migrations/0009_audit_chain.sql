-- The audit hash chain. A sealer gives each committed event a position
-- and a hash over the previous event's hash and the event's fields; see
-- auth.Service.SealAudit. Unsealed events have no position.
ALTER TABLE auth_events ADD COLUMN pos bigint UNIQUE;
ALTER TABLE auth_events ADD COLUMN hash bytea;
CREATE INDEX auth_events_unsealed ON auth_events (seq) WHERE pos IS NULL;
