# redislimit

Package `redislimit` keeps `ratelimit` counters in Redis or Valkey, using go-redis/redis_rate.

The package documentation is in [`redislimit.go`](redislimit.go). To read it with the API, run `go doc ./ratelimit/redislimit`.

To run its tests against a throwaway Valkey container, run `just test-redis`.

## Contents

| Name | What it holds |
|---|---|
| [`redislimit.go`](redislimit.go) | `Backend`, `New`, and `WithPrefix`; the package documentation |

The tests are in the `*_test.go` files next to the code.

## See also

- [Package ratelimit](../../ratelimit/README.md)
