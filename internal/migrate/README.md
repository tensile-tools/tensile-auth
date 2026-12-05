# migrate

Package `migrate` reads numbered SQL migration files for the store packages. `Load` returns every `*.sql` file in a directory, ordered by version, and refuses a gap or a duplicate.

The package documentation is in [`migrate.go`](migrate.go). To read it with the API, run `go doc ./internal/migrate`.

## Contents

| Name | What it holds |
|---|---|
| [`migrate.go`](migrate.go) | The package and its documentation |

The tests are in the `*_test.go` files next to the code.

## See also

- [Package pgstore](../../pgstore/README.md)
- [Package sqlitestore](../../sqlitestore/README.md)
