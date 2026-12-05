package redislimit_test

import (
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"tensile.tools/auth/ratelimit"
	"tensile.tools/auth/ratelimit/limittest"
	"tensile.tools/auth/ratelimit/redislimit"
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
	limittest.Run(t, func(*testing.T) ratelimit.Backend { return redislimit.New(rdb) })
}

func TestPrefixSeparatesApplications(t *testing.T) {
	t.Parallel()
	rdb := newClient(t)
	l := ratelimit.Limit{Rate: 1, Period: time.Hour, Burst: 1}
	key := "prefix-" + time.Now().Format(time.RFC3339Nano)
	a, b := redislimit.New(rdb, redislimit.WithPrefix("app-a:")), redislimit.New(rdb, redislimit.WithPrefix("app-b:"))
	if d, err := a.Allow(t.Context(), key, l); err != nil || d != 0 {
		t.Fatalf("app a: %v, %v", d, err)
	}
	if d, err := b.Allow(t.Context(), key, l); err != nil || d != 0 {
		t.Fatalf("app b shares app a's counter: %v, %v", d, err)
	}
}

func TestOutageIsAnError(t *testing.T) {
	t.Parallel()
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialTimeout: 100 * time.Millisecond})
	t.Cleanup(func() { _ = rdb.Close() })
	if _, err := redislimit.New(rdb).Allow(t.Context(), "k", ratelimit.PerMinute(1)); err == nil {
		t.Fatal("Allow with no server returned no error")
	}
}
