package redisreplay_test

import (
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"tensile.tools/auth/dpop"
	"tensile.tools/auth/dpop/redisreplay"
	"tensile.tools/auth/dpop/replaytest"
)

// envURL names the variable that points the tests at Redis or Valkey.
const envURL = "TENSILE_AUTH_REDIS_URL"

func newClient(t *testing.T) *redis.Client {
	t.Helper()
	url := os.Getenv(envURL)
	if url == "" {
		t.Skipf("%s is not set; run `just test-redis` to test against Valkey", envURL)
	}
	opts, err := redis.ParseURL(url)
	if err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(opts)
	t.Cleanup(func() { _ = rdb.Close() })
	return rdb
}

func TestConformance(t *testing.T) {
	t.Parallel()
	rdb := newClient(t)
	replaytest.Run(t, func(*testing.T) dpop.ReplayCache { return redisreplay.New(rdb) })
}

func TestPrefixSeparatesApplications(t *testing.T) {
	t.Parallel()
	rdb := newClient(t)
	key := dpop.ReplayKey("jkt", time.Now().Format(time.RFC3339Nano))
	until := time.Now().Add(time.Minute)
	a, b := redisreplay.New(rdb, redisreplay.WithPrefix("app-a:")), redisreplay.New(rdb, redisreplay.WithPrefix("app-b:"))
	if fresh, err := a.Spend(t.Context(), key, until); err != nil || !fresh {
		t.Fatalf("app a: %v, %v", fresh, err)
	}
	if fresh, err := b.Spend(t.Context(), key, until); err != nil || !fresh {
		t.Fatalf("app b shares app a's IDs: %v, %v", fresh, err)
	}
}

func TestOutageIsAnError(t *testing.T) {
	t.Parallel()
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialTimeout: 100 * time.Millisecond})
	t.Cleanup(func() { _ = rdb.Close() })
	if _, err := redisreplay.New(rdb).Spend(t.Context(), [32]byte{1}, time.Now().Add(time.Minute)); err == nil {
		t.Fatal("Spend with no server returned no error")
	}
}
