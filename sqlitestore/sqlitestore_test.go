package sqlitestore_test

import (
	"context"
	"database/sql"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/cachestore"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/sqlitestore"
	"tensile.tools/auth/storetest"
)

func open(t *testing.T) *sqlitestore.Store {
	t.Helper()
	st, err := sqlitestore.Open(t.Context(), filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return st
}

func TestConformance(t *testing.T) {
	t.Parallel()
	storetest.Run(t, func(t *testing.T) auth.Store { return open(t) })
}

func TestMigrateIsIdempotent(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "auth.db")
	db, err := sql.Open("sqlite3", sqlitestore.DSN(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for range 3 {
		if err = sqlitestore.Migrate(t.Context(), db); err != nil {
			t.Fatalf("Migrate: %v", err)
		}
	}
	var versions int
	if err = db.QueryRowContext(t.Context(), "SELECT count(*) FROM tensile_auth_schema_version").Scan(&versions); err != nil {
		t.Fatal(err)
	}
	files, err := fs.ReadDir(sqlitestore.Migrations(), ".")
	if err != nil {
		t.Fatal(err)
	}
	if versions != len(files) {
		t.Fatalf("recorded %d versions, want %d", versions, len(files))
	}
}

func TestNewRejectsDatabaseWithoutForeignKeys(t *testing.T) {
	t.Parallel()
	// The driver turns foreign keys on by default, so turn them off explicitly.
	db, err := sql.Open("sqlite3", "file:"+filepath.Join(t.TempDir(), "plain.db")+"?_pragma=foreign_keys(0)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := sqlitestore.New(t.Context(), db); err == nil {
		t.Fatal("New accepted a database opened without sqlitestore.DSN")
	}
}

func TestDSNEscapesPath(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "with space?and#hash.db")
	st, err := sqlitestore.Open(t.Context(), path)
	if err != nil {
		t.Fatalf("Open with special characters in the path: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMigrationsAreExported(t *testing.T) {
	t.Parallel()
	if _, err := sqlitestore.Migrations().Open("0001_init.sql"); err != nil {
		t.Fatalf("Migrations() lacks 0001_init.sql: %v", err)
	}
}

// The service must behave the same on SQLite as on the in-memory store.
func TestServiceEndToEnd(t *testing.T) {
	t.Parallel()
	for name, st := range map[string]auth.Store{"sqlite": open(t), "memory": memstore.New()} {
		svc, err := auth.New(st)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		tok, human, err := svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"read"}})
		if err != nil {
			t.Fatalf("%s: StartSession: %v", name, err)
		}
		a, err := svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "bot", Scopes: []string{"read"}})
		if err != nil {
			t.Fatalf("%s: CreateAgent: %v", name, err)
		}
		agentTok, _, err := svc.Delegate(ctx, human, auth.DelegateSpec{Agent: a.ID})
		if err != nil {
			t.Fatalf("%s: Delegate: %v", name, err)
		}
		if _, err := svc.Rotate(ctx, tok.Reveal()); err != nil {
			t.Fatalf("%s: Rotate: %v", name, err)
		}
		if err := svc.RevokeUser(ctx, "alice"); err != nil {
			t.Fatalf("%s: RevokeUser: %v", name, err)
		}
		if _, err := svc.Authenticate(ctx, agentTok.Reveal()); auth.ReasonOf(err) != auth.ReasonRevoked {
			t.Fatalf("%s: agent token after RevokeUser: reason %q", name, auth.ReasonOf(err))
		}
	}
}

func TestCrashDuringRotation(t *testing.T) {
	path := os.Getenv("SQLITESTORE_CRASH_DB")
	if path == "" {
		path = filepath.Join(t.TempDir(), "auth.db")
		t.Setenv("SQLITESTORE_CRASH_DB", path)
	}
	storetest.CrashDuringRotation(t, path, func(t *testing.T, path string) auth.Store {
		st, err := sqlitestore.Open(t.Context(), path)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(func() { st.Close() })
		return st
	}, sqlitestore.SetMidSwapHook)
}

func TestFactorConformance(t *testing.T) {
	t.Parallel()
	storetest.RunFactors(t, func(t *testing.T) storetest.FullStore { return open(t) })
}

func TestIdentityConformance(t *testing.T) {
	t.Parallel()
	storetest.RunIdentities(t, func(t *testing.T) storetest.IdentityStore { return open(t) })
}

func TestSignupConformance(t *testing.T) {
	t.Parallel()
	storetest.RunSignup(t, func(t *testing.T) storetest.SignupStore { return open(t) })
	storetest.RunSignupSettings(t, func(t *testing.T) auth.Store { return open(t) })
}

func TestEmailConformance(t *testing.T) {
	t.Parallel()
	storetest.RunEmails(t, func(t *testing.T) storetest.EmailStore { return open(t) })
}

func TestTransferConformance(t *testing.T) {
	t.Parallel()
	storetest.RunTransfer(t, func(t *testing.T) storetest.TransferStore { return open(t) })
}

// A cache over the store implements each optional interface that the store
// does, so a service behind the cache keeps approvals, passkeys, step-up,
// device codes, and export.
func TestCacheKeepsOptionalInterfaces(t *testing.T) {
	t.Parallel()
	storetest.RunWrapper(t, open(t), func(s auth.Store) auth.Store { return cachestore.New(s) })
}
