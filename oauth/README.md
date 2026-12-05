# oauth

Package `oauth` is an OAuth 2 and OpenID Connect provider for an `auth.Service`: the authorization code flow with PKCE, the device flow, refresh tokens, token exchange, revocation, introspection, userinfo, discovery, resource indicators, client ID metadata documents, and dynamic registration. Every token it issues is a session of the service.

The package documentation is in [`oauth.go`](oauth.go). To read it with the API, run `go doc ./oauth`.

## Contents

| Name | What it holds |
|---|---|
| [`oauth.go`](oauth.go) | `Provider`, `Config`, `Client`, `GitHubCLI`, `Register`, and the endpoint paths; the package documentation |
| [`server.go`](server.go) | The implementation of `zitadel/oidc`'s `op.Server`, which decides each request |
| [`interaction.go`](interaction.go) | `Authorization`, `Approve`, and `Deny`, for the application's consent page |
| [`device.go`](device.go) | `DeviceRequest`, `ApproveDevice`, and `DenyDevice`, for the application's device page |
| [`resource.go`](resource.go) | `Resource`, a protected resource such as an MCP server |
| [`cimd.go`](cimd.go) | `CIMDConfig`, which says which client ID metadata documents the provider accepts |
| [`register.go`](register.go) | `RegistrationConfig`, for dynamic client registration |
| [`errorpage.go`](errorpage.go) | The finishing of the authorization endpoint's redirects and error pages |

The tests are in the `*_test.go` files next to the code.

## See also

- [Design: OAuth 2, OIDC, and personal access tokens](../docs/design/oauth.md)
- [OpenID conformance](../docs/security/oidc-conformance.md)
- [Example: a server the gh CLI signs in to](../examples/ghserver/README.md)
