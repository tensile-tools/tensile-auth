# mcpauth

Package `mcpauth` makes an MCP server built on the official Go SDK a correct OAuth resource server under the MCP authorization specification: Protected Resource Metadata, audience checks, per-tool scopes, and audited tool calls.

The package documentation is in [`mcpauth.go`](mcpauth.go). To read it with the API, run `go doc ./mcpauth`.

## Contents

| Name | What it holds |
|---|---|
| [`mcpauth.go`](mcpauth.go) | `Protector`, `Options`, `Token`, and `TokenFrom`; the package documentation |
| [`verifier.go`](verifier.go) | `Local`, for this library's tokens, `Introspection`, for another authorization server, and `AuditTo` |
| [`jwt.go`](jwt.go) | `JWT`, a verifier for JWT access tokens from another authorization server |
| [`body.go`](body.go) | The parsing of the JSON-RPC body that the scope check reads |

The tests are in the `*_test.go` files next to the code.

## See also

- [Design: MCP authorization](../docs/design/mcp.md)
- [Design: MCP authorization for applications that already sign people in](../docs/design/mcp-existing-auth.md)
- [Example: an MCP server](../examples/mcpserver/README.md)
