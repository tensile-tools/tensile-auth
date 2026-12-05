-- The audit hash chain. A sealer gives each committed event a position
-- and a hash over the previous event's hash and the event's fields; see
-- auth.Service.SealAudit. Unsealed events have no position.
ALTER TABLE auth_events ADD COLUMN pos INTEGER;
ALTER TABLE auth_events ADD COLUMN hash BLOB;
CREATE UNIQUE INDEX auth_events_pos ON auth_events (pos);
CREATE INDEX auth_events_unsealed ON auth_events (seq) WHERE pos IS NULL;
