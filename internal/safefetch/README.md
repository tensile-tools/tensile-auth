# safefetch

Package `safefetch` fetches small documents from URLs that an attacker may choose, such as OAuth client ID metadata documents, without letting the request reach anything but the public internet.

The package documentation is in [`safefetch.go`](safefetch.go). To read it with the API, run `go doc ./internal/safefetch`.

## Contents

| Name | What it holds |
|---|---|
| [`safefetch.go`](safefetch.go) | The package and its documentation |

The tests are in the `*_test.go` files next to the code.

## See also

- [Package oauth](../../oauth/README.md)
