// Package redisreplay keeps DPoP proof IDs in Redis or Valkey, so every
// server that shares the database accepts a proof once.
//
//	rdb := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
//	v, err := dpop.New(dpop.WithOrigin("https://api.example.com"), dpop.WithReplays(redisreplay.New(rdb)))
package redisreplay

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"tensile.tools/auth/dpop"
)

// DefaultPrefix starts every key the cache writes.
const DefaultPrefix = "tensile-auth:dpop:"

// Cache is a [dpop.ReplayCache] on Redis or Valkey. Each proof the service
// accepts costs one SET NX command, and keys expire on their own when the
// proof stops being accepted.
type Cache struct {
	rdb    redis.UniversalClient
	prefix string
}

var _ dpop.ReplayCache = (*Cache)(nil)

// Option configures [New].
type Option func(*Cache)

// WithPrefix replaces [DefaultPrefix], for example to share one database
// between applications.
func WithPrefix(p string) Option { return func(c *Cache) { c.prefix = p } }

// New returns a Cache that uses rdb: a client, a cluster client, or a
// ring.
func New(rdb redis.UniversalClient, opts ...Option) *Cache {
	c := &Cache{rdb: rdb, prefix: DefaultPrefix}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Spend implements [dpop.ReplayCache].
func (c *Cache) Spend(ctx context.Context, key [32]byte, until time.Time) (bool, error) {
	if !until.After(time.Now()) {
		// The proof can no longer be accepted; there is nothing to record.
		return true, nil
	}
	err := c.rdb.SetArgs(ctx, c.prefix+hex.EncodeToString(key[:]), 1, redis.SetArgs{Mode: "NX", ExpireAt: until}).Err()
	switch {
	case errors.Is(err, redis.Nil):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("redisreplay: %w", err)
	}
	return true, nil
}
