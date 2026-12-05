# dpop

Package `dpop` checks DPoP proofs (RFC 9449), which prove that the caller holds the private key an agent session is bound to, so a stolen agent token is useless without the key.

The package documentation is in [`dpop.go`](dpop.go). To read it with the API, run `go doc ./dpop`.

## Contents

| Name | What it holds |
|---|---|
| [`dpop.go`](dpop.go) | `Verifier`, its options, and the errors; the package documentation |
| [`replay.go`](replay.go) | `ReplayCache` and `Memory`, the in-process cache that accepts each proof ID once |
| [`redisreplay/`](redisreplay) | A `ReplayCache` in Redis or Valkey |
| [`replaytest/`](replaytest) | The conformance suite for `ReplayCache` implementations |

The tests are in the `*_test.go` files next to the code.

## See also

- [Design: proof of possession for agent tokens](../docs/design/dpop.md)
