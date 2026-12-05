# seal

Package `seal` encrypts small secrets at rest, such as TOTP secrets, with AES-256-GCM under a key ring that supports rotation.

The package documentation is in [`seal.go`](seal.go). To read it with the API, run `go doc ./internal/seal`.

## Contents

| Name | What it holds |
|---|---|
| [`seal.go`](seal.go) | The package and its documentation |

The tests are in the `*_test.go` files next to the code.

## See also

- [Package totp](../../totp/README.md)
