# passkey

Package `passkey` signs humans in with passkeys (WebAuthn), using go-webauthn. It returns an `auth.Proof` for `StartSession` or `StepUp`, and it signs approvals whose signature covers the approved action.

The package documentation is in [`passkey.go`](passkey.go). To read it with the API, run `go doc ./passkey`.

## Contents

| Name | What it holds |
|---|---|
| [`passkey.go`](passkey.go) | `Passkeys`, `Config`, registration, sign-in, step-up, and credential management; the package documentation |
| [`approval.go`](approval.go) | `BeginApproval`, `FinishApproval`, `VerifyReceipt`, and `AcceptedCredentials` |

The tests are in the `*_test.go` files next to the code.

## See also

- [Design: human login](../docs/design/human-login.md)
- [Integration guide](../docs/guide.md)
