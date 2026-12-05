package sqlitestore_test

import (
	"database/sql"
	"fmt"
	"io/fs"
	"path/filepath"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/sqlitestore"
	"tensile.tools/auth/storetest"
)

func TestDeviceConformance(t *testing.T) {
	t.Parallel()
	storetest.RunDevices(t, func(t *testing.T) storetest.DeviceStore { return open(t) })
}

// TestRebuildKeepsSessionsAndForeignKeys migrates a database with sessions
// from before migration 0012, which rebuilds auth_sessions, and checks that
// rows, token hashes, and both foreign keys survive.
func TestRebuildKeepsSessionsAndForeignKeys(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, err := sql.Open("sqlite3", sqlitestore.DSN(filepath.Join(t.TempDir(), "auth.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err = db.ExecContext(ctx, `CREATE TABLE tensile_auth_schema_version (
		version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL) STRICT`); err != nil {
		t.Fatal(err)
	}
	for v := 1; v <= 11; v++ {
		applyMigration(t, db, v)
	}
	insert := `INSERT INTO auth_sessions (id, kind, user_id, parent_id, depth, scopes, created_at,
		authenticated_at, last_seen_at, idle_timeout_us, expires_at, current_hash)
		VALUES (?, ?, 'u1', ?, ?, '["repo"]', 1, 1, 1, 3600000000, 9999999999999999, ?)`
	parentHash, childHash := make([]byte, 32), make([]byte, 32)
	parentHash[0], childHash[0] = 1, 2
	if _, err = db.ExecContext(ctx, insert, "ses_parent", 1, nil, 0, parentHash); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, insert, "ses_child", 1, "ses_parent", 1, childHash); err != nil {
		t.Fatal(err)
	}
	for id, h := range map[string][]byte{"ses_parent": parentHash, "ses_child": childHash} {
		if _, err = db.ExecContext(ctx, "INSERT INTO auth_token_hashes VALUES (?, ?)", h, id); err != nil {
			t.Fatal(err)
		}
	}

	if err = sqlitestore.Migrate(ctx, db); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	st, err := sqlitestore.New(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	var h [32]byte
	copy(h[:], childHash)
	child, _, err := st.SessionByHash(ctx, h)
	if err != nil || child.Parent != "ses_parent" || child.Scopes[0] != "repo" {
		t.Fatalf("SessionByHash after the rebuild = %+v, %v", child, err)
	}
	if _, err := db.ExecContext(ctx, insert, "ses_orphan", 1, "ses_missing", 1, make([]byte, 32)); err == nil {
		t.Fatal("the rebuilt table accepts a parent that doesn't exist")
	}
	if _, err := db.ExecContext(ctx, "DELETE FROM auth_sessions WHERE id = 'ses_parent'"); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM auth_token_hashes").Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Fatalf("%d token hashes survived deleting their sessions; the cascades are gone", left)
	}
	if _, err := db.ExecContext(ctx, insert, "ses_pat", int(auth.SessionRefresh), nil, 0, parentHash); err != nil {
		t.Fatalf("the rebuilt table rejects kind %d: %v", auth.SessionRefresh, err)
	}
}

func applyMigration(t *testing.T, db *sql.DB, v int) {
	t.Helper()
	ctx := t.Context()
	matches, err := fs.Glob(sqlitestore.Migrations(), fmt.Sprintf("%04d_*.sql", v))
	if err != nil || len(matches) != 1 {
		t.Fatalf("finding migration %d: %v", v, err)
	}
	body, err := fs.ReadFile(sqlitestore.Migrations(), matches[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, string(body)); err != nil {
		t.Fatalf("applying %s: %v", matches[0], err)
	}
	if _, err = db.ExecContext(ctx, "INSERT INTO tensile_auth_schema_version VALUES (?, 0)", v); err != nil {
		t.Fatal(err)
	}
}
