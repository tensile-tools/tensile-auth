# preset

Package `preset` gives a complete, explicit configuration in one line, such as `preset.MustGet(preset.Standard)`. Each preset has a versioned name whose expansion never changes once released, and states the OWASP ASVS 5.0 level it reaches.

The package documentation is in [`preset.go`](preset.go). To read it with the API, run `go doc ./preset`.

## Contents

| Name | What it holds |
|---|---|
| [`preset.go`](preset.go) | `Preset`, `Get`, `MustGet`, `ServiceOptions`, and the presets themselves; the package documentation |
| [`describe.go`](describe.go) | `Describe`, which prints a preset's expansion in plain words |

The tests are in the `*_test.go` files next to the code.

## See also

- [Design: versioned presets](../docs/design/presets.md)
- [Command tensile-auth-preset](../cmd/tensile-auth-preset/README.md)
- [OWASP ASVS 5.0 self-assessment](../docs/security/asvs-5.0.md)
