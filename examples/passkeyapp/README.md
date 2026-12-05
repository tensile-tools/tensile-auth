# passkeyapp

A minimal web application with passkey sign-up, sign-in, step-up, and recovery codes. It also mounts the admin API at `/admin/api/`, with the first account as its only administrator. It keeps everything in memory. Run `go run ./examples/passkeyapp` and open http://localhost:8080 in Chrome or Firefox.

The package documentation is in [`main.go`](main.go). To read it with the API, run `go doc ./examples/passkeyapp`.

## Contents

| Name | What it holds |
|---|---|
| [`main.go`](main.go) | The server, its JSON routes, and the admin API |
| [`index.html`](index.html) | The one page, which runs the passkey ceremonies |

The tests are in the `*_test.go` files next to the code.

## See also

- [Integration guide](../../docs/guide.md)
- [Package authadmin](../../authadmin/README.md)
