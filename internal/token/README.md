# token

Package `token` generates, parses, and hashes the opaque bearer tokens of sessions: a brand, a kind, an underscore, and 49 base62 characters that end in a checksum, for example `tss_…`. Only a token's SHA-256 digest is stored.

The package documentation is in [`token.go`](token.go). To read it with the API, run `go doc ./internal/token`.

## Contents

| Name | What it holds |
|---|---|
| [`token.go`](token.go) | The package and its documentation |

The tests are in the `*_test.go` files next to the code.

## See also

- [Design and invariants](../../docs/ARCHITECTURE.md)
