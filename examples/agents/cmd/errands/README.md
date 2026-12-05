# errands

The CLI of the Errands example. `errands login` signs in with the OAuth device flow, the way `gh auth login` does, and stores the token in the user's config directory; `list`, `add`, and `done` call the API with it. `pay`, run with an agent's token, asks to mark a task paid, prints the approval's summary, link, and QR code, and waits with `Prefer: wait=60` until the person approves. To run it, run `go run ./examples/agents/cmd/errands login`.

The package documentation is in [`main.go`](main.go). To read it with the API, run `go doc ./examples/agents/cmd/errands`.

## Contents

| Name | What it holds |
|---|---|
| [`main.go`](main.go) | The commands, the device-flow sign-in, and the API calls |
| [`pay.go`](pay.go) | `pay`: the agent's side of an approval |
| [`qr.go`](qr.go) | A QR encoder ported from the elements' `qr.ts`, and its terminal drawing |
| [`testdata/qr.json`](testdata/qr.json) | Codes from `qr.ts` that the Go port must match |

## See also

- [The Errands example and its tour](../../../../examples/agents/README.md)
