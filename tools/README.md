# tools

A separate Go module for the development tools and the generators, so their dependencies stay out of the library's `go.mod`. The `justfile` runs its tools with `go tool -modfile=tools/go.mod`.

## Contents

| Name | What it holds |
|---|---|
| [`go.mod`](go.mod) | The tools: `gorelease`, `govulncheck`, and `gofumpt` |
| [`go.sum`](go.sum) | The checksums of their dependencies |
| [`commonpasswords/`](commonpasswords) | Regenerates `password/common.txt` from SecLists |
