# commonpasswords

Command `commonpasswords` regenerates `password/common.txt` and `password/common.LICENSE` from SecLists' list of the most common passwords. It keeps the first 10,000 entries of at least 8 characters, lowercased and without duplicates. From the repository root, run `cd tools && go run ./commonpasswords -out ../password`.

The package documentation is in [`main.go`](main.go). To read it with the API, run `go doc ./tools/commonpasswords`.

## Contents

| Name | What it holds |
|---|---|
| [`main.go`](main.go) | The command |

## See also

- [Package password](../../password/README.md)
