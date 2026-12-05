# federation

Package `federation` signs humans in through external identity providers: Google and any other OpenID Connect issuer, and GitHub. It links accounts by issuer and subject, never by email address, and never creates accounts itself.

The package documentation is in [`federation.go`](federation.go). To read it with the API, run `go doc ./federation`.

## Contents

| Name | What it holds |
|---|---|
| [`federation.go`](federation.go) | `Federation`, `Config`, sign-in, and account linking; the package documentation |
| [`provider.go`](provider.go) | `Provider`, with `NewOIDC` for OpenID Connect issuers and `NewGitHub` for GitHub |

The tests are in the `*_test.go` files next to the code.

## See also

- [Design: social login with safe account linking](../docs/design/federation.md)
- [Integration guide](../docs/guide.md)
