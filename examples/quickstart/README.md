# quickstart

Passkey sign-in in one file: run `go run ./examples/quickstart`, open http://localhost:8080, and press **Continue**. The agent skill's recipe is the same code.

The package documentation is in [`main.go`](main.go). To read it with the API, run `go doc ./examples/quickstart`.

## Contents

| Name | What it holds |
|---|---|
| [`main.go`](main.go) | The whole server: the service, passkeys, `authroutes.Mount`, and the page |
| [`index.html`](index.html) | The page, which signs in with the browser client |

The tests are in the `*_test.go` files next to the code.

## See also

- [Integration guide](../../docs/guide.md)
- [Agent skill](../../skills/tensile-auth/SKILL.md)
