# pwned

Package `pwned` checks passwords against the Have I Been Pwned range API, for `password.Config.Breached`. It sends only the first five characters of the password's SHA-1 hash.

The package documentation is in [`pwned.go`](pwned.go). To read it with the API, run `go doc ./password/pwned`.

## Contents

| Name | What it holds |
|---|---|
| [`pwned.go`](pwned.go) | `Checker`, `New`, and `Options`; the package documentation |

The tests are in the `*_test.go` files next to the code.

## See also

- [Package password](../../password/README.md)
