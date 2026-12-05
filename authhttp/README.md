# authhttp

Package `authhttp` connects an `auth.Service` to `net/http`: the middleware that reads credentials, the `Mux` where every route declares a rule, cookie sign-in helpers, approvals, and problem responses.

The package documentation is in [`authhttp.go`](authhttp.go). To read it with the API, run `go doc ./authhttp`.

## Contents

| Name | What it holds |
|---|---|
| [`authhttp.go`](authhttp.go) | `Middleware`, `Require`, `RequireNeed`, `RequireScope`, `RequireFresh`, `Error`, `WriteProblem`, `SetCookie`, and the options; the package documentation |
| [`mux.go`](mux.go) | `Mux`, `Rule`, `Public`, `Need`, and `Mux.Check`, which refuses a route without a rule |
| [`session.go`](session.go) | `SignIn`, `PendingSignIn`, `CompleteSignIn`, `StepUp`, `SignOut`, and the client IP options |
| [`approval.go`](approval.go) | `Approvable`, which turns an agent's refusal into an approval its human grants, `WithApprovalURL`, `WithApprovalWait`, which caps how long a retry waits for the person and the wait the refusal offers, and `PreferWait` |
| [`signinpage.go`](signinpage.go) | `WithSignInPage`, which sends a signed-out browser that opens the approval page, or another page you list, to sign-in with a `return_to` path, and `SafeReturnTo`, which accepts only a relative path on the same origin |
| [`bridge.go`](bridge.go) | `Bridge`, which puts an application's own login in front of the OAuth provider |
| [`device.go`](device.go) | `DeviceLabel`, which names a browser from its user agent, and `WithRotation` |
| [`devicebound.go`](devicebound.go) | `WithDeviceBound` and `DeviceBound`, for Device Bound Session Credentials (DBSC): sessions bound to a key in the browser's hardware |
| [`devtools.go`](devtools.go) | `DevTools`, the browser client's developer panel on `localhost`, and `WithFreshHeader` |

The tests are in the `*_test.go` files next to the code.

## See also

- [Integration guide](../docs/guide.md)
- [Design: MCP authorization for applications that already sign people in](../docs/design/mcp-existing-auth.md)
- [Error catalog](../docs/errors.md)
