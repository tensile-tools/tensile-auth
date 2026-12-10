# design

One design document per feature: the problem, the decisions, and the tests that hold them.

## Contents

| Name | What it holds |
|---|---|
| [`human-login.md`](human-login.md) | Passkeys, recovery codes, TOTP, and step-up |
| [`passwords.md`](passwords.md) | Email and password sign-in |
| [`oauth.md`](oauth.md) | OAuth 2, OIDC, personal access tokens, the device flow, and token exchange |
| [`mcp.md`](mcp.md) | MCP authorization and the `mcpauth` package |
| [`mcp-existing-auth.md`](mcp-existing-auth.md) | MCP authorization for applications that already sign people in |
| [`existing-apps.md`](existing-apps.md) | Router adapters, app-owned sessions, and throttling errors for applications that already sign people in |
| [`agent-signup.md`](agent-signup.md) | Agent self-signup and claims |
| [`dpop.md`](dpop.md) | Proof of possession for agent tokens |
| [`federation.md`](federation.md) | Sign-in through external identity providers with safe account linking |
| [`audit-chain.md`](audit-chain.md) | The tamper-evident audit log |
| [`authadmin.md`](authadmin.md) | The admin API |
| [`leakscan.md`](leakscan.md) | Revoking leaked tokens |
| [`presets.md`](presets.md) | Versioned presets |
| [`export.md`](export.md) | Export and import of every sign-in record, and bcrypt hashes from other products |
| [`quotas.md`](quotas.md) | Quota hooks for agents, agent sessions, and personal access tokens |
| [`server.md`](server.md) | The Docker server and the TypeScript SDK |
| [`v1.md`](v1.md) | The path from v0.1.0 to v1.0 |

## See also

- [Design and invariants](../ARCHITECTURE.md)
