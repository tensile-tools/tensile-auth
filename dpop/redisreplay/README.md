# redisreplay

Package `redisreplay` keeps DPoP proof IDs in Redis or Valkey, so every server that shares the database accepts a proof once.

The package documentation is in [`redisreplay.go`](redisreplay.go). To read it with the API, run `go doc ./dpop/redisreplay`.

To run its tests against a throwaway Valkey container, run `just test-redis`.

## Contents

| Name | What it holds |
|---|---|
| [`redisreplay.go`](redisreplay.go) | `Cache`, `New`, and `WithPrefix`; the package documentation |

The tests are in the `*_test.go` files next to the code.

## See also

- [Package dpop](../../dpop/README.md)
