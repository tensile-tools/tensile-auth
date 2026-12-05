# ghserver

A minimal GitHub-compatible server that the gh CLI signs in to with `gh auth login --hostname`. It shows how an application serves the `oauth` package: the device flow, the code flow, personal access tokens, and the parts of GitHub's API that gh calls during sign-in. The OpenID conformance suite runs against it.

The package documentation is in [`main.go`](main.go). To read it with the API, run `go doc ./examples/ghserver`.

To run the real gh CLI against it on port 443 (Linux, needs gh), run `just test-gh`.

## Contents

| Name | What it holds |
|---|---|
| [`main.go`](main.go) | The server, its clients, and the GitHub API routes gh calls; the command documentation, with how to run it with a self-signed certificate |

The tests are in the `*_test.go` files next to the code.

## See also

- [Package oauth](../../oauth/README.md)
- [OpenID conformance](../../docs/security/oidc-conformance.md)
