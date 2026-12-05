# tensile-auth-preset

Command `tensile-auth-preset` prints what a preset expands to: every setting, the ASVS level it reaches, what it misses, and its deviations. To print the default preset, run `go run ./cmd/tensile-auth-preset`. To print another, name it, for example `strict@1`. Add `-json` for the expansion as JSON, and `-all` to print every preset.

The package documentation is in [`main.go`](main.go). To read it with the API, run `go doc ./cmd/tensile-auth-preset`.

## Contents

| Name | What it holds |
|---|---|
| [`main.go`](main.go) | The command |

The tests are in the `*_test.go` files next to the code.

## See also

- [Package preset](../../preset/README.md)
- [Design: versioned presets](../../docs/design/presets.md)
