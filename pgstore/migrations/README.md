# migrations

The PostgreSQL schema of `pgstore`, as numbered migrations. `pgstore.Migrate` applies the pending ones in one transaction, and `pgstore.Migrations` returns them for an application's own migration tool. Each file is one step, named `NNNN_topic.sql`; a migration never changes once released.

## Contents

| Name | What it holds |
|---|---|
| [`0001_init.sql`](0001_init.sql) | Agents, sessions, and every token hash a session has issued |
| [`0002_events.sql`](0002_events.sql) | The audit log |
| [`0003_step_up.sql`](0003_step_up.sql) | How each session authenticated, for step-up |
| [`0004_factors.sql`](0004_factors.sql) | Ceremony state, user handles, and passkey credentials |
| [`0005_recovery_codes.sql`](0005_recovery_codes.sql) | Recovery codes, as SHA-256 hashes |
| [`0006_totp.sql`](0006_totp.sql) | TOTP factors, with sealed secrets |
| [`0007_event_attempts.sql`](0007_event_attempts.sql) | The operation, reason, and client of failed attempts, on events |
| [`0008_rate_limits.sql`](0008_rate_limits.sql) | Rate-limit counters for `pgstore.RateLimits` |
| [`0009_audit_chain.sql`](0009_audit_chain.sql) | The audit hash chain: each sealed event's position and hash |
| [`0010_agent_signup.sql`](0010_agent_signup.sql) | Agents that signed themselves up, until a human claims them |
| [`0011_event_source.sql`](0011_event_source.sql) | Where a secret scanner found a leaked token, on events |
| [`0012_admin.sql`](0012_admin.sql) | The actor who made a change on someone else's behalf, on events |
| [`0013_app_tokens.sql`](0013_app_tokens.sql) | Personal access tokens, OAuth tokens, and device codes |
| [`0014_signup_settings.sql`](0014_signup_settings.sql) | Structured event detail and the runtime signup settings |
| [`0015_dpop.sql`](0015_dpop.sql) | DPoP key bindings on sessions, and the proof IDs of `pgstore.ProofReplays` |
| [`0016_identities.sql`](0016_identities.sql) | External identities at providers such as Google |
| [`0017_session_devices.sql`](0017_session_devices.sql) | The device label, user agent, and rotation time of each session |
| [`0018_emails.sql`](0018_emails.sql) | Sign-in email addresses and password hashes |
| [`0019_session_resource.sql`](0019_session_resource.sql) | The resource (RFC 8707) a grant and its tokens are for |

## See also

- [Package pgstore](../../pgstore/README.md)
