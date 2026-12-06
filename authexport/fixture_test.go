package authexport_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/descope/virtualwebauthn"
	"github.com/jackc/pgx/v5/pgxpool"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authexport"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/pgstore"
	"tensile.tools/auth/sqlitestore"
	"tensile.tools/auth/storetest"
	"tensile.tools/auth/totp"
)

// Store is every interface the tests use.
type Store = storetest.TransferStore

var rp = virtualwebauthn.RelyingParty{ID: "tensile.test", Name: "Tensile", Origin: "https://tensile.test"}

// keyring returns a TOTP key ring with one random key named id.
func keyring(t *testing.T, id string) totp.Keyring {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return totp.Keyring{Primary: id, Keys: map[string][]byte{id: key}}
}

// recipient returns a post-quantum hybrid identity and its recipient.
func recipient(t *testing.T) (*age.HybridIdentity, age.Recipient) {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	r := id.Recipient()
	return id, r
}

// storeKinds makes empty stores of each kind. Postgres needs
// TENSILE_AUTH_PG_URL; without it, its cases skip.
var storeKinds = []struct {
	name string
	open func(t *testing.T) Store
}{
	{"memstore", func(*testing.T) Store { return memstore.New() }},
	{"sqlite", openSQLite},
	{"postgres", openPostgres},
}

func openSQLite(t *testing.T) Store {
	t.Helper()
	st, err := sqlitestore.Open(t.Context(), filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	return st
}

// openPostgres returns a store in a fresh schema that is dropped when the
// test ends.
func openPostgres(t *testing.T) Store {
	t.Helper()
	dsn := os.Getenv("TENSILE_AUTH_PG_URL")
	if dsn == "" {
		t.Skip("TENSILE_AUTH_PG_URL is not set; run `just test-pg` to test against Postgres")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	var b [6]byte
	if _, err = rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	schema := "x_" + hex.EncodeToString(b[:])
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		if _, err := admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("dropping schema %s: %v", schema, err)
		}
		admin.Close()
	})
	if err := pgstore.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pgstore.New(pool)
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// allowAll is a limiter that allows every attempt.
type allowAll struct{}

func (allowAll) Allow(context.Context, auth.Attempt) (time.Duration, error) { return 0, nil }
func (allowAll) Report(context.Context, auth.Attempt, bool)                 {}

// code returns the TOTP code of secret at t, per RFC 6238.
func code(secret []byte, t time.Time) string {
	return codeAt(secret, t.Unix()/30)
}

func codeAt(secret []byte, step int64) string {
	mac := hmac.New(sha1.New, secret)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

// secretOf reads the secret from an otpauth URI.
func secretOf(t *testing.T, uri string) []byte {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	s, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// export writes st's export for id's recipient, and returns the
// ciphertext and the plaintext, decrypted with age.Decrypt directly.
func export(t *testing.T, st Store, o authexport.Options, id age.Identity) (cipher, plain []byte) {
	t.Helper()
	var out bytes.Buffer
	if _, err := authexport.Export(t.Context(), st, &out, o); err != nil {
		t.Fatalf("Export: %v", err)
	}
	r, err := age.Decrypt(bytes.NewReader(out.Bytes()), id)
	if err != nil {
		t.Fatalf("age.Decrypt: %v", err)
	}
	plain, err = io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), plain
}

// encrypt encrypts plain to r, as an export does.
func encrypt(t *testing.T, plain []byte, r age.Recipient) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := age.Encrypt(&out, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
