# storetest

Package `storetest` is the conformance suite for `auth.Store` implementations. Every store passes `storetest.Run`, and each optional store interface has its own suite.

The package documentation is in [`storetest.go`](storetest.go). To read it with the API, run `go doc ./storetest`.

## Contents

| Name | What it holds |
|---|---|
| [`storetest.go`](storetest.go) | `Run` and `Factory`, and the core cases; the package documentation |
| [`factors.go`](factors.go) | `RunFactors`, for `auth.FactorStore`: passkeys, recovery codes, and TOTP |
| [`signup.go`](signup.go) | `RunSignup`, for agent self-signup |
| [`signup_settings.go`](signup_settings.go) | `RunSignupSettings` |
| [`devices.go`](devices.go) | `RunDevices`, for device authorization codes |
| [`identities.go`](identities.go) | `RunIdentities`, for federated identities |
| [`emails.go`](emails.go) | `RunEmails`, for email addresses and passwords |
| [`transfer.go`](transfer.go) | `RunTransfer`, for `auth.TransferStore`: export snapshots and ordering, and all-or-nothing imports |
| [`crash.go`](crash.go) | `CrashDuringRotation`, which kills a process in the middle of a token rotation |
| [`admin.go`](admin.go) | Cases for what the admin API and the audit chain read |
| [`apptokens.go`](apptokens.go) | Cases for personal access tokens and OAuth tokens |
| [`keys.go`](keys.go) | Cases for DPoP key bindings |
| [`quota.go`](quota.go) | Cases for agent and token caps |

## See also

- [Design and invariants: the security invariants each case enforces](../docs/ARCHITECTURE.md)
