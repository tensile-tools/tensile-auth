# authexport

Package `authexport` writes and reads the export format: every sign-in record of an install in one age-encrypted JSON Lines file. People leave for another install or another product, or move between store kinds, and sign in there as the same user with the same password, passkey, TOTP code, recovery code, and external identity.

The package documentation is in [`doc.go`](doc.go). To read it with the API, run `go doc ./authexport`.

## Contents

| Name | What it holds |
|---|---|
| [`doc.go`](doc.go) | The package documentation |
| [`format.go`](format.go) | The line types of the format, `Format`, `Version`, `MaxLine`, and `Counts` |
| [`export.go`](export.go) | `Export`, `Options`, the `Store` interface, and `CreateFile` |
| [`import.go`](import.go) | `Import`, `ImportOptions`, and `ImportReport`, with every check on a file |
| [`passphrase.go`](passphrase.go) | `NewPassphrase`, a generated 128-bit passphrase and its age recipient |
| [`errors.go`](errors.go) | The refusals of `Export` and `Import` |
| [`testdata/export_v1.jsonl`](testdata/export_v1.jsonl) | The golden file of format version 1, decrypted |

The tests are in the `*_test.go` files next to the code:

- `refusals_test.go` has one named test for each refusal in the design.
- `roundtrip_test.go` has `TestRoundTripSignsEveryoneIn`, which runs for each pair of memstore, SQLite, and Postgres. The Postgres cases skip unless `TENSILE_AUTH_PG_URL` is set.
- `golden_test.go` holds the format. To rewrite the golden file after you raise `Version`, run `go test ./authexport -run TestGoldenExport -update`.
- `fuzz_test.go` has `FuzzParse`, which fuzzes the decrypted file.

## See also

- [Design: export and import](../docs/design/export.md)
- [Design and invariants: invariants 177 to 181](../docs/ARCHITECTURE.md)
