# authroutes

Package `authroutes` mounts every route the browser client and its elements call, with one call to `Mount`: passkey and email and password sign-up, sign-in, step-up, TOTP, recovery codes, sign-out, the person's approvals, sessions, and activity, and the browser client itself.

The package documentation is in [`authroutes.go`](authroutes.go). To read it with the API, run `go doc ./authroutes`.

## Contents

| Name | What it holds |
|---|---|
| [`authroutes.go`](authroutes.go) | `Config`, `Mount`, and the passkey, TOTP, recovery, and session routes; the package documentation |
| [`account.go`](account.go) | The account routes for the elements: approvals, sessions, activity, and undoing a recovery |
| [`passwords.go`](passwords.go) | The email and password routes |
| [`pages.go`](pages.go) | `Links`, and the pages that open links from email |
| [`pages/`](pages) | The HTML pages and script for links in email |

The tests are in the `*_test.go` files next to the code.

## See also

- [Integration guide](../docs/guide.md)
- [Browser client](../client/README.md)
