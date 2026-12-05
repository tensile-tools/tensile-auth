package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"tensile.tools/auth/cachestore"
	"tensile.tools/auth/dpop"
	"tensile.tools/auth/internal/seal"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/password"
	"tensile.tools/auth/pgstore"
	"tensile.tools/auth/ratelimit"
	"tensile.tools/auth/ratelimit/redislimit"
	"tensile.tools/auth/sqlitestore"
)

// openOptions are what openDeps does beyond opening.
type openOptions struct {
	// migrate is the migrate mode; "" for commands that never migrate,
	// such as check, which only reports.
	migrate string
	// wait is how long to retry a Postgres that doesn't answer.
	wait time.Duration
}

// openDeps opens what the server runs on and returns a function that
// closes it.
func openDeps(ctx context.Context, cfg *Config, m mode, e Env, log *slog.Logger, o openOptions) (*deps, func(), error) {
	if m == modeDev {
		return devDeps(cfg, e)
	}
	db, err := openDatabase(ctx, cfg.DatabaseURL, o.wait)
	if err != nil {
		return nil, nil, err
	}
	d, err := dbDeps(ctx, cfg, db, log, o)
	if err != nil {
		db.close()
		return nil, nil, err
	}
	if cfg.OAuth.Enabled && d.keys != nil {
		d.provider = newProvider(cfg, d)
	}
	return d, func() {
		if d.closeLimits != nil {
			d.closeLimits()
		}
		db.close()
	}, nil
}

func dbDeps(ctx context.Context, cfg *Config, db *database, log *slog.Logger, o openOptions) (*deps, error) {
	if o.migrate != "" {
		if err := db.prepareSchema(ctx, o.migrate); err != nil {
			return nil, err
		}
	} else if err := db.checkSchemaForCheck(ctx, cfg.Migrate); err != nil {
		return nil, err
	}
	d := &deps{db: db}
	switch db.kind {
	case dbPostgres:
		st := pgstore.New(db.pool)
		d.store, d.factors = st, st
		replays := pgstore.NewProofReplays(db.pool)
		d.replays = replays
		d.background = append(d.background, pruneEvery(replays, time.Hour, log))
		// One watcher keeps the cache fresh and feeds the event stream,
		// which is down until it listens.
		d.events = newBroadcaster(false)
		watched := fanout{b: d.events}
		if cfg.Cache.Enabled {
			cache := cachestore.New(st)
			// Off until Watch listens: before then, it would miss
			// another replica's revocation, and readiness reports it.
			cache.SetBypass(true)
			d.store = cache
			watched.cache = cache
			d.ready = append(d.ready, readyCheck{"cache_watcher", watcherReady(cache)})
		}
		pool := db.pool
		d.background = append(d.background, func(ctx context.Context) { pgstore.Watch(ctx, pool, watched, log) })
	case dbSQLite:
		// One node reads its own file, so no cache sits in front of it.
		st, err := sqlitestore.New(ctx, db.sql)
		if err != nil {
			return nil, err
		}
		d.store, d.factors = st, st
		d.replays = dpop.NewMemory()
		d.events = newBroadcaster(true)
	}
	d.ready = append(d.ready,
		readyCheck{"database", db.ping},
		readyCheck{"schema", func(ctx context.Context) error {
			s, err := db.schemas(ctx)
			if err != nil {
				return err
			}
			return s.match()
		}},
	)
	if err := d.openLimits(ctx, cfg.RateLimits.Backend, db); err != nil {
		return nil, err
	}
	if err := d.openKeys(ctx, cfg, db, log, o.migrate != ""); err != nil {
		return nil, err
	}
	if cfg.Passwords.Enabled {
		// check may run before the first start made any key; it sends
		// nothing, so no secret is needed then.
		m, err := newMailer(cfg.Passwords.MailerURL, cfg.RPID, func() [][]byte {
			if d.keys == nil {
				return nil
			}
			return d.keys.webhookSecrets(time.Now())
		})
		if err != nil {
			return nil, err
		}
		d.mailer = m
	}
	return d, nil
}

// outbound returns the client for hooks and webhooks, signed with the
// live webhook secrets. Call it once per server, so the 16-call bound is
// shared.
func (d *deps) outbound() *outbound {
	if d.out == nil {
		keys := d.keys
		d.out = newOutbound(func() [][]byte { return keys.webhookSecrets(time.Now()) })
	}
	return d.out
}

// resealInterval is how often a server reseals TOTP secrets left under
// an older key.
const resealInterval = time.Hour

// openKeys checks the master key and loads every stored key. A server
// that serves also writes the key-check value on first start and
// generates missing keys; check only reads.
func (d *deps) openKeys(ctx context.Context, cfg *Config, db *database, log *slog.Logger, serving bool) error {
	master, err := parseMasterKey(cfg.MasterKey)
	if err != nil {
		return err
	}
	now := time.Now()
	if serving {
		if perr := db.prepareKeys(ctx, master, now); perr != nil {
			return perr
		}
	} else if s, serr := db.schemas(ctx); serr != nil || s.serverHave == 0 {
		if serr != nil {
			return serr
		}
		return d.useCheckAuditKey(nil) // no keys table yet: serve creates it
	}
	ks, err := db.loadKeys(ctx, master)
	if err != nil {
		return err
	}
	d.keys = ks
	if !serving {
		return d.useCheckAuditKey(ks.auditKey())
	}
	d.totpKeys = ks.totpKeyring(now)
	d.auditKey = ks.auditKey()
	d.background = append(d.background, resealEvery(db, ks, d.totpKeys, resealInterval, log))
	return nil
}

// useCheckAuditKey sets the audit key for check, which reads and writes
// no events: the stored key, or a key that lives as long as the process
// when serve hasn't generated one yet.
func (d *deps) useCheckAuditKey(stored []byte) error {
	if stored != nil {
		d.auditKey = stored
		return nil
	}
	d.auditKey = make([]byte, seal.KeySize)
	if _, err := rand.Read(d.auditKey); err != nil {
		return fmt.Errorf("generating a temporary audit key: %w", err)
	}
	return nil
}

// watcherReady fails while the watcher can't listen, so an orchestrator
// can route around a replica that lost its listen connection. The cache
// is bypassed meanwhile, so the replica stays correct, only slower.
func watcherReady(cache cachestore.Store) func(context.Context) error {
	return func(context.Context) error {
		if cache.Bypassed() {
			return errors.New("the cache watcher isn't listening, so the cache is bypassed")
		}
		return nil
	}
}

// openLimits opens the rate-limit backend and adds its readiness check.
func (d *deps) openLimits(ctx context.Context, backend string, db *database) error {
	switch {
	case backend == backendPostgres:
		d.limits = pgstore.NewRateLimits(db.pool)
	case backend == backendMemory:
		d.limits = ratelimit.NewMemory()
	case strings.HasPrefix(backend, "redis://"), strings.HasPrefix(backend, "rediss://"):
		opts, err := redis.ParseURL(backend)
		if err != nil {
			return errors.New("rate_limits.backend isn't a valid redis:// URL")
		}
		rdb := redis.NewClient(opts)
		if err := rdb.Ping(ctx).Err(); err != nil {
			return errors.Join(fmt.Errorf("rate_limits.backend: Redis doesn't answer: %w", err), rdb.Close())
		}
		d.limits = redislimit.New(rdb)
		d.closeLimits = func() {
			if err := rdb.Close(); err != nil {
				return // nothing to do on the way out
			}
		}
	}
	limits := d.limits
	d.ready = append(d.ready, readyCheck{"rate_limits", func(ctx context.Context) error {
		// A generous limit on a key of its own, so the check never
		// throttles anyone.
		_, err := limits.Allow(ctx, "server:readyz", ratelimit.Limit{Rate: 1 << 20, Burst: 1 << 20, Period: time.Second})
		return err
	}})
	return nil
}

// devDeps keeps everything in this process: memory, TOTP and audit keys
// that live as long as the process, and mail written to stderr.
func devDeps(cfg *Config, e Env) (*deps, func(), error) {
	key, secret, audit := make([]byte, seal.KeySize), make([]byte, seal.KeySize), make([]byte, seal.KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, fmt.Errorf("generating the dev TOTP key: %w", err)
	}
	if _, err := rand.Read(audit); err != nil {
		return nil, nil, fmt.Errorf("generating the dev audit key: %w", err)
	}
	if _, err := rand.Read(secret); err != nil {
		return nil, nil, fmt.Errorf("generating the dev webhook secret: %w", err)
	}
	store := memstore.New()
	d := &deps{
		store: store, factors: store, limits: ratelimit.NewMemory(),
		totpKeys: seal.Keyring{Primary: "dev", Keys: map[string][]byte{"dev": key}},
		auditKey: audit,
		mailer:   password.DevMailer(e.Stderr),
	}
	if cfg.Passwords.MailerURL != "" {
		m, err := newMailer(cfg.Passwords.MailerURL, cfg.RPID, func() [][]byte { return [][]byte{secret} })
		if err != nil {
			return nil, nil, err
		}
		d.mailer = m
		fmt.Fprintf(e.Stderr, "dev: the mail webhook secret for this run is %s\n", formatWebhookSecret(secret))
	}
	return d, func() {}, nil
}

// checkSchemaForCheck is what check reports about the schema without
// changing it: a newer schema always, and pending migrations when
// migrate is check, since serve would refuse them too.
func (db *database) checkSchemaForCheck(ctx context.Context, mode string) error {
	s, err := db.schemas(ctx)
	if err != nil {
		return err
	}
	if err := s.newer(); err != nil {
		return err
	}
	if mode == "check" && s.pending() {
		return fmt.Errorf("migrate is check and migrations are pending (library %d of %d, server %d of %d): run tensile-auth-server migrate first",
			s.libraryHave, s.libraryWant, s.serverHave, s.serverWant)
	}
	return nil
}

// pruneEvery deletes expired DPoP proof IDs every interval.
func pruneEvery(r *pgstore.ProofReplays, interval time.Duration, log *slog.Logger) func(context.Context) {
	return func(ctx context.Context) {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, err := r.Prune(ctx); err != nil && ctx.Err() == nil {
					log.LogAttrs(ctx, slog.LevelWarn, "pruning DPoP proof IDs", slog.String("error", err.Error()))
				}
			}
		}
	}
}
