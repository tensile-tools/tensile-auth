# examples

Runnable applications built on the library, in the library's own module. Each Go example runs with `go run ./examples/<name>` from the repository root, and its tests run with the rest of the module. `server/` runs with `docker compose`.

## Contents

| Name | What it holds |
|---|---|
| [`quickstart/`](quickstart) | Passkey sign-in in one file: the smallest complete server |
| [`passkeyapp/`](passkeyapp) | Passkey sign-up, sign-in, step-up, recovery codes, and the admin API, in memory |
| [`ghserver/`](ghserver) | A GitHub-compatible server that the gh CLI signs in to, through the OAuth provider |
| [`mcpserver/`](mcpserver) | An MCP server protected by `mcpauth`, with the OAuth provider in the same binary |
| [`server/`](server) | A `docker compose` file that runs the tensile-auth server with Postgres 18 |
| [`agents/`](agents) | Errands, a complete app with agents limited to one household, approvals, a CLI, and an MCP server |

## See also

- [Integration guide](../docs/guide.md)
