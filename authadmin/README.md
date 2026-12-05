# authadmin

Package `authadmin` is an HTTP API for an application's administrators, human or agent: users with their sessions and delegation trees, agents, revocation, the audit log, and alerts.

The package documentation is in [`authadmin.go`](authadmin.go). To read it with the API, run `go doc ./authadmin`.

## Contents

| Name | What it holds |
|---|---|
| [`authadmin.go`](authadmin.go) | `New`, the `Authorizer` that decides who is an administrator, options, and the package documentation |
| [`handlers.go`](handlers.go) | The route table and the handler of each route |
| [`json.go`](json.go) | The JSON shapes of the API, which match the schemas in `openapi.json` |
| [`alerts.go`](alerts.go) | `AlertPolicy`, which tunes the alerts that `GET /v1/alerts` derives from the audit log, and `AlertSource`, which adds alerts from other state |
| [`chain.go`](chain.go) | `WithChainCheck`, which sets how often `GET /v1/audit/chain` verifies the hash chain |
| [`directory.go`](directory.go) | `Directory` and `Profile`, for showing the application's own user profiles |
| [`openapi.json`](openapi.json) | The OpenAPI document of the API, served by the handler |
| [`openapi.go`](openapi.go) | `OpenAPI`, which returns the document for servers that merge it into their own |

The tests are in the `*_test.go` files next to the code.

## See also

- [Design: the admin API](../docs/design/authadmin.md)
- [Integration guide](../docs/guide.md)
