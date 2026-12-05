-- The resource (RFC 8707) an OAuth grant and its tokens are for, such as
-- an MCP server's URI, or empty for a token without an audience.
ALTER TABLE auth_sessions ADD COLUMN resource TEXT NOT NULL DEFAULT '';
