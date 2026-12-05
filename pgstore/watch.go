package pgstore

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Invalidator is a cache that a watcher keeps fresh. cachestore.Store
// implements it.
type Invalidator interface {
	// Invalidate clears the cache.
	Invalidate()
	// SetBypass turns the cache off (true) or back on (false).
	SetBypass(on bool)
}

// Backoff bounds for Watch's reconnection attempts.
const (
	minBackoff = 100 * time.Millisecond
	maxBackoff = 10 * time.Second
)

// Watch keeps cache fresh across processes. It listens on [ChangeChannel]
// and clears cache whenever any process commits a rotation, revocation, or
// deletion in the schema that holds the auth tables (notifications naming
// another schema are ignored, and untagged ones are not), so a revocation on one server takes effect on every server in
// the time it takes Postgres to deliver a notification.
//
// While Watch can't listen, for example because its connection dropped, a
// notification could be missed, so it turns cache off with SetBypass and
// every lookup reads the database. The cache also stays off until Watch
// first starts listening. It reconnects with exponential backoff
// from 100 ms to 10 s, clears the cache, and turns it back on.
//
// Watch holds one connection from pool for as long as it runs. It returns
// when ctx is done. Start it before serving requests:
//
//	cache := cachestore.New(pgstore.New(pool))
//	go pgstore.Watch(ctx, pool, cache, logger)
//
// Lookups cached before Watch starts listening are safe: it clears the
// cache once it is listening, so a change committed in between is never
// served.
//
//	svc, err := auth.New(cache)
func Watch(ctx context.Context, pool *pgxpool.Pool, cache Invalidator, log *slog.Logger) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	cache.SetBypass(true) // nothing is listening yet
	backoff := minBackoff
	for {
		connected, err := listen(ctx, pool, cache)
		cache.SetBypass(true)
		if ctx.Err() != nil {
			return
		}
		if connected {
			backoff = minBackoff
		}
		log.LogAttrs(ctx, slog.LevelWarn, "auth cache watcher lost its connection; cache bypassed until it reconnects",
			slog.String("error", err.Error()), slog.Duration("retry_in", backoff))
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// listen runs one LISTEN session. It reports whether it started listening.
func listen(ctx context.Context, pool *pgxpool.Pool, cache Invalidator) (bool, error) {
	pc, err := pool.Acquire(ctx)
	if err != nil {
		return false, fmt.Errorf("pgstore: acquiring watch connection: %w", err)
	}
	conn := pc.Hijack() // a listening connection must not go back to the pool
	// Close even after ctx is canceled, which is how Watch normally stops.
	defer conn.Close(context.WithoutCancel(ctx))
	var schema string
	if err := conn.QueryRow(ctx, tableSchema).Scan(&schema); err != nil {
		return false, fmt.Errorf("pgstore: finding the schema of the auth tables: %w", err)
	}
	if _, err := conn.Exec(ctx, "LISTEN "+ChangeChannel); err != nil {
		return false, fmt.Errorf("pgstore: listening: %w", err)
	}
	// Changes committed before LISTEN took effect were never announced, so
	// clear the cache once now, then trust the notifications.
	cache.Invalidate()
	cache.SetBypass(false)
	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			return true, fmt.Errorf("pgstore: waiting for notifications: %w", err)
		}
		// Fail closed: ignore a notification only when it clearly names a
		// different schema. An empty payload, from a writer that doesn't
		// tag its schema, clears the cache.
		if n.Payload == schema || n.Payload == "" {
			cache.Invalidate()
		}
	}
}
