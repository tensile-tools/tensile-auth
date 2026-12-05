# docs

The library's documentation: how to integrate it, its errors, its design and security invariants, how to release it, and the designs behind each feature.

## Contents

| Name | What it holds |
|---|---|
| [`guide.md`](guide.md) | The integration guide, from nothing to passkeys, passwords, recovery, step-up, tokens, agents, and approvals |
| [`guide-node.md`](guide-node.md) | The Node integration guide: a Next.js app on the tensile-auth server, from `npm install` to passkeys, step-up, agents, and approvals |
| [`server.md`](server.md) | The server's operator guide: install, configuration, keys, backups, upgrades, the proxy, monitoring, and troubleshooting |
| [`export.md`](export.md) | The leaving guide: export, import, imports from Auth0, Clerk, and Supabase, and the export format |
| [`errors.md`](errors.md) | The error catalog: every problem code a client can see, with its status and fix |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Design and invariants: principles, libraries, key decisions, and the security invariants with their tests |
| [`RELEASING.md`](RELEASING.md) | The gate every release passes, and the steps to cut one |
| [`design/`](design) | One design document per feature |
| [`security/`](security) | The security self-assessment, the cryptography inventory with its post-quantum plan, and the OpenID conformance results |
