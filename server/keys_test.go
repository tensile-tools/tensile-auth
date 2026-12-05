package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/totp"
)

var otherMasterKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))

// migrated opens url with both schemas migrated.
func migrated(t *testing.T, dbURL string) *database {
	t.Helper()
	db := openTestDB(t, dbURL)
	if err := db.migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	return db
}

func keyIDs(t *testing.T, db *database) []string {
	t.Helper()
	var ids []string
	err := db.withKeys(t.Context(), func(tx keyTx) error {
		keys, err := tx.list(t.Context())
		for i := range keys {
			ids = append(ids, keys[i].kind+"/"+keys[i].id)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

func TestAWrongMasterKeyStopsTheServerAndGeneratesNoKeys(t *testing.T) {
	t.Parallel()
	databases(t, func(t *testing.T, url string) {
		db := migrated(t, url)
		master, err := parseMasterKey(testMasterKey)
		if err != nil {
			t.Fatal(err)
		}
		// The first start writes the key-check value and generates keys.
		if err := db.prepareKeys(t.Context(), master, time.Now()); err != nil {
			t.Fatal(err)
		}
		if ids := keyIDs(t, db); len(ids) != 1+len(generated) {
			t.Fatalf("keys after the first start: %v", ids)
		}
		// Leave only the key-check value, so a start that generates keys
		// would show.
		deleteKeysExceptCheck(t, db)
		for _, cmd := range [][]string{serveArgs, {"check"}, {"keys", "status"}, {"keys", "rotate", "totp"}} {
			e, _, stderr := testEnv(cmd, serveEnv(url, "TENSILE_AUTH_MASTER_KEY="+otherMasterKey)...)
			if code := Main(t.Context(), e); code != exitRefused || !strings.Contains(stderr.String(), "doesn't open the key-check value") {
				t.Errorf("%s with the wrong master key: exit %d: %s", cmd[0], code, stderr)
			}
			if strings.Contains(stderr.String(), otherMasterKey) {
				t.Error("the refusal echoes the master key")
			}
		}
		if ids := keyIDs(t, db); len(ids) != 1 || ids[0] != "check/v1" {
			t.Errorf("a wrong master key changed the keys: %v", ids)
		}
	})
}

func deleteKeysExceptCheck(t *testing.T, db *database) {
	t.Helper()
	var err error
	if db.kind == dbPostgres {
		_, err = db.pool.Exec(t.Context(), "DELETE FROM auth_server_keys WHERE kind <> 'check'")
	} else {
		_, err = db.sql.ExecContext(t.Context(), "DELETE FROM auth_server_keys WHERE kind <> 'check'")
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestKeysStatusRotateAndRewrap(t *testing.T) {
	t.Parallel()
	databases(t, func(t *testing.T, url string) {
		e, _, stderr := testEnv(serveArgs, serveEnv(url)...)
		if code := startServer(t, e, stderr).stop(); code != exitOK {
			t.Fatalf("serve: exit %d: %s", code, stderr)
		}
		run := func(env []string, args ...string) (int, string) {
			t.Helper()
			re, rout, rerr := testEnv(args, env...)
			re.ReadFile = files{"/run/secrets/next": otherMasterKey + "\n"}.read
			code := Main(t.Context(), re)
			return code, rout.String() + rerr.String()
		}
		code, out := run(serveEnv(url), "keys", "status")
		if code != exitOK || strings.Count(out, "current") != len(rotatable) {
			t.Fatalf("status: exit %d: %s", code, out)
		}
		if code, out = run(serveEnv(url), "keys", "rotate", "totp"); code != exitOK || !strings.Contains(out, "Restart every server") {
			t.Fatalf("rotate totp: exit %d: %s", code, out)
		}
		if code, out = run(serveEnv(url), "keys", "status"); code != exitOK || !strings.Contains(out, "next") {
			t.Fatalf("status after rotate: exit %d: %s", code, out)
		}
		if code, out = run(serveEnv(url), "keys", "rotate", "passwords"); code != exitRefused || !strings.Contains(out, "unknown key kind") {
			t.Errorf("rotate an unknown kind: exit %d: %s", code, out)
		}
		if code, out = run(serveEnv(url), "keys", "rewrap"); code != exitRefused || !strings.Contains(out, "--new-master-key-file") {
			t.Errorf("rewrap without a file: exit %d: %s", code, out)
		}
		if code, out = run(serveEnv(url), "keys", "rewrap", "--new-master-key-file", "/run/secrets/next"); code != exitOK || !strings.Contains(out, "Rewrapped 7 keys") {
			t.Fatalf("rewrap: exit %d: %s", code, out)
		}
		// The old master key no longer opens anything; the new one does.
		if code, out = run(serveEnv(url), "keys", "status"); code != exitRefused {
			t.Errorf("status with the old key after rewrap: exit %d: %s", code, out)
		}
		next := serveEnv(url, "TENSILE_AUTH_MASTER_KEY="+otherMasterKey)
		if code, out = run(next, "keys", "status"); code != exitOK {
			t.Errorf("status with the new key: exit %d: %s", code, out)
		}
		e, _, stderr = testEnv(serveArgs, next...)
		if code := startServer(t, e, stderr).stop(); code != exitOK {
			t.Errorf("serve with the new key: exit %d: %s", code, stderr)
		}
		// Each change recorded a server event.
		_, st := reopenService(t, url)
		evs, err := st.ListEvents(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{"server.key_created", "server.key_rotated", "server.keys_rewrapped"}, Limit: 100})
		if err != nil || len(evs) != len(generated)+2 {
			t.Errorf("server events: %d, %v", len(evs), err)
		}
	})
}

func TestOpenIDKeySetCarriesBothKeysDuringRotation(t *testing.T) {
	t.Parallel()
	db := migrated(t, sqliteURL(t))
	master := mustMaster(t)
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if err := db.prepareKeys(t.Context(), master, t0); err != nil {
		t.Fatal(err)
	}
	ks, err := db.loadKeys(t.Context(), master)
	if err != nil {
		t.Fatal(err)
	}
	first, err := ks.oidcSigningKey(t0)
	if err != nil {
		t.Fatal(err)
	}
	t1 := t0.Add(time.Hour)
	next, err := db.rotateKey(t.Context(), master, kindOIDC, t1)
	if err != nil {
		t.Fatal(err)
	}
	if ks, err = db.loadKeys(t.Context(), master); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		at      time.Time
		signer  string
		publish []string
	}{
		{t1, first.KeyID, []string{first.KeyID, next.id}},                             // published ahead
		{t1.Add(rotationLead + time.Second), next.id, []string{first.KeyID, next.id}}, // old still verifies
		{t1.Add(2*rotationLead + time.Second), next.id, []string{next.id}},            // old gone
	}
	for _, tc := range cases {
		signer, err := ks.oidcSigningKey(tc.at)
		if err != nil || signer.KeyID != tc.signer || signer.Algorithm != "ES256" {
			t.Errorf("at %s: signer %s (%v), want %s", tc.at, signer.KeyID, err, tc.signer)
		}
		set, err := ks.oidcKeySet(tc.at)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, k := range set.Keys {
			if !k.IsPublic() {
				t.Errorf("the key set publishes a private key %s", k.KeyID)
			}
			got = append(got, k.KeyID)
		}
		if fmt.Sprint(got) != fmt.Sprint(tc.publish) {
			t.Errorf("at %s: key set %v, want %v", tc.at, got, tc.publish)
		}
	}
}

func TestWebhookAndCheckpointRotation(t *testing.T) {
	t.Parallel()
	db := migrated(t, sqliteURL(t))
	master := mustMaster(t)
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if err := db.prepareKeys(t.Context(), master, t0); err != nil {
		t.Fatal(err)
	}
	t1 := t0.Add(time.Hour)
	for _, kind := range []string{kindWebhook, kindCheckpoint} {
		if _, err := db.rotateKey(t.Context(), master, kind, t1); err != nil {
			t.Fatal(err)
		}
	}
	ks, err := db.loadKeys(t.Context(), master)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(ks.webhookSecrets(t1)); n != 2 {
		t.Errorf("webhook secrets during rotation: %d, want 2", n)
	}
	if n := len(ks.webhookSecrets(t1.Add(rotationLead + time.Second))); n != 1 {
		t.Errorf("webhook secrets after rotation: %d, want 1", n)
	}
	id, _, ok := ks.checkpointKey(t1)
	if !ok || len(ks.checkpointPublicKeys()) != 2 || !strings.HasPrefix(id, "checkpoint-") {
		t.Errorf("checkpoint key %s; public keys %d", id, len(ks.checkpointPublicKeys()))
	}
}

// TestTOTPRotationReseals rotates the TOTP key, reseals every secret
// under the new key, and confirms the factor through the totp package
// with only the new key, so the server's resealing matches the package.
func TestTOTPRotationReseals(t *testing.T) {
	t.Parallel()
	databases(t, func(t *testing.T, url string) {
		ctx := t.Context()
		db := migrated(t, url)
		master := mustMaster(t)
		t0 := time.Now()
		if err := db.prepareKeys(ctx, master, t0); err != nil {
			t.Fatal(err)
		}
		ks, err := db.loadKeys(ctx, master)
		if err != nil {
			t.Fatal(err)
		}
		svc, st := reopenService(t, url)
		factors, ok := st.(auth.FactorStore)
		if !ok {
			t.Fatal("not a factor store")
		}
		old := ks.totpKeyring(t0)
		tp, err := totp.New(svc, factors, old, totp.Options{})
		if err != nil {
			t.Fatal(err)
		}
		_, p, err := svc.StartSession(ctx, "usr_totp", auth.StartOptions{})
		if err != nil {
			t.Fatal(err)
		}
		uri, err := tp.Enroll(ctx, p, "Test", "usr_totp")
		if err != nil {
			t.Fatal(err)
		}
		next, err := db.rotateKey(ctx, master, kindTOTP, t0)
		if err != nil {
			t.Fatal(err)
		}
		if ks, err = db.loadKeys(ctx, master); err != nil {
			t.Fatal(err)
		}
		ring := ks.totpKeyring(next.activeAt)
		if ring.Primary != next.id || len(ring.Keys) != 2 {
			t.Fatalf("keyring after rotation: primary %s, %d keys", ring.Primary, len(ring.Keys))
		}
		if counts, cerr := db.totpCounts(ctx); cerr != nil || counts[old.Primary] != 1 {
			t.Fatalf("before resealing: %v", counts)
		}
		if n, rerr := db.resealTOTP(ctx, ring); rerr != nil || n != 1 {
			t.Fatalf("resealed %d: %v", n, rerr)
		}
		if counts, cerr := db.totpCounts(ctx); cerr != nil || counts[next.id] != 1 || counts[old.Primary] != 0 {
			t.Errorf("after resealing: %v", counts)
		}
		// Only the new key: the secret opens, so the binding matches.
		onlyNew := ring
		onlyNew.Keys = map[string][]byte{next.id: ring.Keys[next.id]}
		tp2, err := totp.New(svc, factors, onlyNew, totp.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tp2.Confirm(ctx, p, codeFor(t, uri, time.Now())); err != nil {
			t.Errorf("confirm after resealing: %v", err)
		}
	})
}

// codeFor returns the TOTP code for an otpauth:// URI at now (RFC 6238).
func codeFor(t *testing.T, uri string, now time.Time) string {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil {
		t.Fatal(err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(now.Unix()/30))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

func mustMaster(t *testing.T) []byte {
	t.Helper()
	m, err := parseMasterKey(testMasterKey)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
