# leakscan

Package `leakscan` revokes session tokens that a secret scanner finds in public. Its `Handler` takes alerts in the format of GitHub's secret-scanning partner program, checks their signatures, and revokes each reported token with every session delegated from it.

The package documentation is in [`leakscan.go`](leakscan.go). To read it with the API, run `go doc ./leakscan`.

## Contents

| Name | What it holds |
|---|---|
| [`leakscan.go`](leakscan.go) | `Handler`, `New`, the options, and the limits; the package documentation |
| [`keys.go`](keys.go) | `KeySource` and `GitHubKeys`, which fetch the keys that sign the alerts |
| [`window.go`](window.go) | The bounded memory of recent alerts that refuses replays |

The tests are in the `*_test.go` files next to the code.

## See also

- [Design: leaked-token revocation](../docs/design/leakscan.md)
