// Package redislimit keeps [ratelimit] counters in Redis or Valkey, using
// go-redis/redis_rate. Every server that shares the database shares the
// counters, and the time comes from the database server, so they agree.
//
//	rdb := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
//	lim, err := ratelimit.New(redislimit.New(rdb), ratelimit.DefaultRules())
//	svc, err := auth.New(store, auth.WithLimiter(lim))
package redislimit

import (
	"context"
	"fmt"
	"time"

	"github.com/go-redis/redis_rate/v10"
	"github.com/redis/go-redis/v9"

	"tensile.tools/auth/ratelimit"
)

// DefaultPrefix starts every key the backend writes.
const DefaultPrefix = "tensile-auth:ratelimit:"

// Backend is a [ratelimit.Backend] on Redis or Valkey.
type Backend struct {
	lim    *redis_rate.Limiter
	prefix string
}

var _ ratelimit.Backend = (*Backend)(nil)

// Option configures [New].
type Option func(*Backend)

// WithPrefix replaces [DefaultPrefix], for example to share one database
// between applications.
func WithPrefix(p string) Option { return func(b *Backend) { b.prefix = p } }

// New returns a Backend that uses rdb: a client, a cluster client, or a
// ring.
func New(rdb redis.UniversalClient, opts ...Option) *Backend {
	b := &Backend{lim: redis_rate.NewLimiter(rdb), prefix: DefaultPrefix}
	for _, opt := range opts {
		opt(b)
	}
	return b
}

// Allow implements [ratelimit.Backend].
func (b *Backend) Allow(ctx context.Context, key string, l ratelimit.Limit) (time.Duration, error) {
	res, err := b.lim.Allow(ctx, b.prefix+key, redis_rate.Limit{Rate: l.Rate, Burst: l.Burst, Period: l.Period})
	if err != nil {
		return 0, fmt.Errorf("redislimit: %w", err)
	}
	if res.Allowed > 0 {
		return 0, nil
	}
	return max(res.RetryAfter, time.Millisecond), nil
}
