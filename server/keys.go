package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/seal"
	"tensile.tools/auth/pgstore"
	"tensile.tools/auth/sqlitestore"
)

// The kinds of key the server keeps sealed in auth_server_keys.
const (
	kindCheck      = "check"      // the key-check value, not a key
	kindTOTP       = "totp"       // seals TOTP secrets
	kindOIDC       = "oidc"       // signs ID tokens, ES256
	kindCheckpoint = "checkpoint" // signs audit checkpoints, Ed25519
	kindWebhook    = "webhook"    // signs hooks and webhooks, HMAC-SHA256
	kindAudit      = "audit"      // keys address labels in the audit log, HMAC-SHA256; never rotates
)

// generated are the kinds the first start generates: every rotatable kind
// and the audit key. The audit key doesn't rotate, because a new key
// gives every address a new label, and events from before and after the
// change could no longer be linked.
var generated = append(slices.Clone(rotatable), kindAudit)

// rotatable are the kinds keys rotate accepts, in the order status shows
// them.
var rotatable = []string{kindTOTP, kindOIDC, kindCheckpoint, kindWebhook}

// rotationLead is how long a new TOTP or OpenID Connect key is published
// before it seals or signs, and how long an old OpenID Connect or webhook
// key keeps verifying after the new one takes over.
const rotationLead = 24 * time.Hour

// checkPlaintext is what the key-check value seals.
const checkPlaintext = "tensile-auth-server key check v1"

// errWrongMasterKey means master_key doesn't open the key-check value.
var errWrongMasterKey = errors.New("master_key doesn't open the key-check value in the database: " +
	"set master_key to the key this database was first started with; the server generates no keys with a key that doesn't match")

// storedKey is a row of auth_server_keys.
type storedKey struct {
	kind, id  string
	sealed    []byte
	createdAt time.Time
	activeAt  time.Time
	retiredAt time.Time // zero while it isn't retired
}

func (k *storedKey) aad() []byte { return []byte("tensile-auth-server/keys/" + k.kind + "/" + k.id) }

// live reports whether k still verifies at now.
func (k *storedKey) live(now time.Time) bool { return k.retiredAt.IsZero() || now.Before(k.retiredAt) }

// masterRing is the key ring the master key forms. Every key the server
// stores is sealed under it.
func masterRing(master []byte) seal.Keyring {
	return seal.Keyring{Primary: "master", Keys: map[string][]byte{"master": master}}
}

// keyTx is one locked transaction on auth_server_keys.
type keyTx interface {
	list(ctx context.Context) ([]storedKey, error)
	insert(ctx context.Context, k *storedKey) error
	update(ctx context.Context, k *storedKey) error
	// record writes a server.* event, in the transaction where the store
	// allows it.
	record(ctx context.Context, ev auth.Event) error
}

// keysLock serializes key changes across replicas.
const keysLock int64 = 0x7465_6e73_6b65_7973 // "tenskeys"

// withKeys runs fn in one transaction that holds the keys lock. Events
// fn records commit with it on Postgres, and right after it on SQLite,
// whose store can't join another transaction.
func (db *database) withKeys(ctx context.Context, fn func(keyTx) error) error {
	if db.kind == dbPostgres {
		return pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", keysLock); err != nil {
				return fmt.Errorf("taking the keys lock: %w", err)
			}
			return fn(pgKeys{tx})
		})
	}
	tx, err := db.sql.BeginTx(ctx, nil) // IMMEDIATE, through sqlitestore.DSN
	if err != nil {
		return fmt.Errorf("beginning a keys transaction: %w", err)
	}
	k := &sqliteKeys{tx: tx}
	if ferr := fn(k); ferr != nil {
		return errors.Join(ferr, ignoreTxDone(tx.Rollback()))
	}
	if cerr := tx.Commit(); cerr != nil {
		return cerr
	}
	if len(k.events) == 0 {
		return nil
	}
	st, err := sqlitestore.New(ctx, db.sql)
	if err != nil {
		return err
	}
	for i := range k.events {
		ev := &k.events[i]
		if err := st.RecordEvent(ctx, *ev); err != nil {
			return fmt.Errorf("recording %s: %w", ev.Kind, err)
		}
	}
	return nil
}

type pgKeys struct{ tx pgx.Tx }

func (p pgKeys) list(ctx context.Context) ([]storedKey, error) {
	rows, err := p.tx.Query(ctx, "SELECT kind, id, sealed, created_at, active_at, retired_at FROM auth_server_keys ORDER BY kind, active_at, id")
	if err != nil {
		return nil, fmt.Errorf("listing keys: %w", err)
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (storedKey, error) {
		var k storedKey
		var retired *time.Time
		err := r.Scan(&k.kind, &k.id, &k.sealed, &k.createdAt, &k.activeAt, &retired)
		if retired != nil {
			k.retiredAt = *retired
		}
		return k, err
	})
}

func (p pgKeys) insert(ctx context.Context, k *storedKey) error {
	_, err := p.tx.Exec(ctx, "INSERT INTO auth_server_keys (kind, id, sealed, created_at, active_at, retired_at) VALUES ($1, $2, $3, $4, $5, $6)",
		k.kind, k.id, k.sealed, k.createdAt, k.activeAt, nullTime(k.retiredAt))
	return err
}

func (p pgKeys) update(ctx context.Context, k *storedKey) error {
	_, err := p.tx.Exec(ctx, "UPDATE auth_server_keys SET sealed = $3, retired_at = $4 WHERE kind = $1 AND id = $2",
		k.kind, k.id, k.sealed, nullTime(k.retiredAt))
	return err
}

func (p pgKeys) record(ctx context.Context, ev auth.Event) error {
	return pgstore.New(p.tx).RecordEvent(ctx, ev)
}

func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

type sqliteKeys struct {
	tx     *sql.Tx
	events []auth.Event
}

func (s *sqliteKeys) list(ctx context.Context) ([]storedKey, error) {
	rows, err := s.tx.QueryContext(ctx, "SELECT kind, id, sealed, created_at, active_at, retired_at FROM auth_server_keys ORDER BY kind, active_at, id")
	if err != nil {
		return nil, fmt.Errorf("listing keys: %w", err)
	}
	defer rows.Close()
	var out []storedKey
	for rows.Next() {
		var k storedKey
		var created, active int64
		var retired sql.NullInt64
		if err := rows.Scan(&k.kind, &k.id, &k.sealed, &created, &active, &retired); err != nil {
			return nil, err
		}
		k.createdAt, k.activeAt = time.UnixMicro(created).UTC(), time.UnixMicro(active).UTC()
		if retired.Valid {
			k.retiredAt = time.UnixMicro(retired.Int64).UTC()
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *sqliteKeys) insert(ctx context.Context, k *storedKey) error {
	_, err := s.tx.ExecContext(ctx, "INSERT INTO auth_server_keys (kind, id, sealed, created_at, active_at, retired_at) VALUES (?, ?, ?, ?, ?, ?)",
		k.kind, k.id, k.sealed, k.createdAt.UnixMicro(), k.activeAt.UnixMicro(), nullMicros(k.retiredAt))
	return err
}

func (s *sqliteKeys) update(ctx context.Context, k *storedKey) error {
	_, err := s.tx.ExecContext(ctx, "UPDATE auth_server_keys SET sealed = ?, retired_at = ? WHERE kind = ? AND id = ?",
		k.sealed, nullMicros(k.retiredAt), k.kind, k.id)
	return err
}

func (s *sqliteKeys) record(_ context.Context, ev auth.Event) error {
	s.events = append(s.events, ev)
	return nil
}

func nullMicros(t time.Time) sql.NullInt64 {
	if t.IsZero() {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: t.UnixMicro(), Valid: true}
}

// checkMaster opens the key-check value. It returns found false when
// there is none yet.
func checkMaster(keys []storedKey, ring seal.Keyring) (found bool, err error) {
	for i := range keys {
		k := &keys[i]
		if k.kind != kindCheck {
			continue
		}
		plain, _, err := ring.Open(k.sealed, k.aad())
		if err != nil || string(plain) != checkPlaintext {
			return true, errWrongMasterKey
		}
		return true, nil
	}
	return false, nil
}

// newKeyMaterial generates the secret of a key of kind.
func newKeyMaterial(kind string) ([]byte, error) {
	switch kind {
	case kindTOTP, kindWebhook, kindAudit:
		b := make([]byte, seal.KeySize)
		_, err := rand.Read(b)
		return b, err
	case kindOIDC:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		return x509.MarshalPKCS8PrivateKey(k)
	case kindCheckpoint:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv.Seed(), err
	}
	return nil, fmt.Errorf("unknown key kind %q", kind)
}

func newKeyID(kind string, now time.Time) (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return kind + "-" + now.UTC().Format("20060102") + "-" + hex.EncodeToString(b[:]), nil
}

// sealNew seals fresh material of kind, active from activeAt.
func sealNew(ring seal.Keyring, kind string, now, activeAt time.Time) (storedKey, error) {
	id, err := newKeyID(kind, now)
	if err != nil {
		return storedKey{}, err
	}
	k := storedKey{kind: kind, id: id, createdAt: now, activeAt: activeAt}
	material, err := newKeyMaterial(kind)
	if err != nil {
		return storedKey{}, fmt.Errorf("generating a %s key: %w", kind, err)
	}
	if k.sealed, err = ring.Seal(material, k.aad()); err != nil {
		return storedKey{}, err
	}
	return k, nil
}

// prepareKeys checks the master key and, once it opens the key-check
// value, generates each kind of key that has none. The first start writes
// the key-check value. A master key that doesn't open it stops the
// server before anything is generated.
func (db *database) prepareKeys(ctx context.Context, master []byte, now time.Time) error {
	ring := masterRing(master)
	return db.withKeys(ctx, func(tx keyTx) error {
		keys, err := tx.list(ctx)
		if err != nil {
			return err
		}
		found, err := checkMaster(keys, ring)
		if err != nil {
			return err
		}
		if !found {
			if err := writeCheck(ctx, tx, ring, now); err != nil {
				return err
			}
		}
		for _, kind := range generated {
			if slices.ContainsFunc(keys, func(k storedKey) bool { return k.kind == kind }) {
				continue
			}
			if err := addFirstKey(ctx, tx, ring, kind, now); err != nil {
				return err
			}
		}
		return nil
	})
}

func writeCheck(ctx context.Context, tx keyTx, ring seal.Keyring, now time.Time) error {
	check := storedKey{kind: kindCheck, id: "v1", createdAt: now, activeAt: now}
	var err error
	if check.sealed, err = ring.Seal([]byte(checkPlaintext), check.aad()); err != nil {
		return err
	}
	if err := tx.insert(ctx, &check); err != nil {
		return fmt.Errorf("writing the key-check value: %w", err)
	}
	return nil
}

func addFirstKey(ctx context.Context, tx keyTx, ring seal.Keyring, kind string, now time.Time) error {
	k, err := sealNew(ring, kind, now, now)
	if err != nil {
		return err
	}
	if err := tx.insert(ctx, &k); err != nil {
		return fmt.Errorf("storing the first %s key: %w", kind, err)
	}
	return tx.record(ctx, serverEvent("server.key_created", now, k.id))
}

func serverEvent(kind string, at time.Time, detail string) auth.Event {
	return auth.Event{Kind: auth.EventKind(kind), At: at, Detail: detail, Source: "server"}
}

// rotateKey adds the next key of kind:
//
//   - totp: published now, seals from rotationLead on. Each secret is
//     resealed on its next use and by the background pass; the old key
//     stays to open the rest.
//   - oidc: published in the key set now, signs from rotationLead on; the
//     old key stops verifying rotationLead after that.
//   - checkpoint: signs from now on; old public keys stay, so old
//     checkpoints keep verifying.
//   - webhook: signs from now on; the old secret also signs until
//     rotationLead from now, as Standard Webhooks allows.
func (db *database) rotateKey(ctx context.Context, master []byte, kind string, now time.Time) (storedKey, error) {
	if !slices.Contains(rotatable, kind) {
		return storedKey{}, fmt.Errorf("unknown key kind %q: use one of %v", kind, rotatable)
	}
	ring := masterRing(master)
	var next storedKey
	err := db.withKeys(ctx, func(tx keyTx) error {
		keys, err := tx.list(ctx)
		if err != nil {
			return err
		}
		if found, cerr := checkMaster(keys, ring); cerr != nil || !found {
			return errors.Join(cerr, errors.New("the database has no keys yet: start the server once before rotating"))
		}
		activeAt, retireAfter := now, time.Duration(0)
		switch kind {
		case kindTOTP:
			activeAt = now.Add(rotationLead)
		case kindOIDC:
			activeAt, retireAfter = now.Add(rotationLead), rotationLead
		case kindWebhook:
			retireAfter = rotationLead
		}
		if rerr := retire(ctx, tx, keys, kind, activeAt, retireAfter); rerr != nil {
			return rerr
		}
		if next, err = sealNew(ring, kind, now, activeAt); err != nil {
			return err
		}
		if err := tx.insert(ctx, &next); err != nil {
			return fmt.Errorf("storing the next %s key: %w", kind, err)
		}
		return tx.record(ctx, serverEvent("server.key_rotated", now, next.id))
	})
	return next, err
}

// retire marks the live keys of kind retired once the next key takes
// over at activeAt, plus retireAfter. A retired TOTP key still opens
// secrets, and a retired checkpoint key still verifies.
func retire(ctx context.Context, tx keyTx, keys []storedKey, kind string, activeAt time.Time, retireAfter time.Duration) error {
	for i := range keys {
		k := &keys[i]
		if k.kind != kind || !k.retiredAt.IsZero() {
			continue
		}
		k.retiredAt = activeAt.Add(retireAfter)
		if err := tx.update(ctx, k); err != nil {
			return fmt.Errorf("retiring %s: %w", k.id, err)
		}
	}
	return nil
}

// rewrapKeys reseals every stored key under newMaster in one transaction.
// Every key must open under oldMaster first, so a wrong old key changes
// nothing.
func (db *database) rewrapKeys(ctx context.Context, oldMaster, newMaster []byte, now time.Time) (int, error) {
	oldRing, newRing := masterRing(oldMaster), masterRing(newMaster)
	n := 0
	err := db.withKeys(ctx, func(tx keyTx) error {
		keys, err := tx.list(ctx)
		if err != nil {
			return err
		}
		if found, cerr := checkMaster(keys, oldRing); cerr != nil || !found {
			return errors.Join(cerr, errors.New("the database has no key-check value: nothing to rewrap"))
		}
		for i := range keys {
			k := &keys[i]
			plain, _, err := oldRing.Open(k.sealed, k.aad())
			if err != nil {
				return fmt.Errorf("key %s/%s doesn't open under the current master key; nothing was changed", k.kind, k.id)
			}
			if k.sealed, err = newRing.Seal(plain, k.aad()); err != nil {
				return err
			}
			if err = tx.update(ctx, k); err != nil {
				return fmt.Errorf("rewrapping %s: %w", k.id, err)
			}
		}
		n = len(keys)
		return tx.record(ctx, serverEvent("server.keys_rewrapped", now, fmt.Sprintf("%d keys", n)))
	})
	return n, err
}

// keySet is every key the server loaded, opened.
type keySet struct {
	keys []storedKey // without the key-check value
	open map[string][]byte
}

// loadKeys opens every stored key. It fails on a wrong master key.
func (db *database) loadKeys(ctx context.Context, master []byte) (*keySet, error) {
	ring := masterRing(master)
	ks := &keySet{open: map[string][]byte{}}
	err := db.withKeys(ctx, func(tx keyTx) error {
		keys, err := tx.list(ctx)
		if err != nil {
			return err
		}
		if _, err := checkMaster(keys, ring); err != nil {
			return err
		}
		for i := range keys {
			k := &keys[i]
			if k.kind == kindCheck {
				continue
			}
			plain, _, err := ring.Open(k.sealed, k.aad())
			if err != nil {
				return fmt.Errorf("key %s/%s doesn't open under master_key", k.kind, k.id)
			}
			ks.keys = append(ks.keys, *k)
			ks.open[k.id] = plain
		}
		return nil
	})
	return ks, err
}

// current returns the key of kind that seals or signs at now: the one
// that became active last.
func (ks *keySet) current(kind string, now time.Time) (storedKey, bool) {
	var best storedKey
	ok := false
	for i := range ks.keys {
		k := &ks.keys[i]
		if k.kind == kind && !now.Before(k.activeAt) && (!ok || k.activeAt.After(best.activeAt)) {
			best, ok = *k, true
		}
	}
	return best, ok
}

// totpKeyring returns every TOTP key, so any secret opens, with the
// current one as primary.
func (ks *keySet) totpKeyring(now time.Time) seal.Keyring {
	ring := seal.Keyring{Keys: map[string][]byte{}}
	for i := range ks.keys {
		k := &ks.keys[i]
		if k.kind == kindTOTP {
			ring.Keys[k.id] = ks.open[k.id]
		}
	}
	if cur, ok := ks.current(kindTOTP, now); ok {
		ring.Primary = cur.id
	}
	return ring
}

// oidcSigningKey returns the key that signs ID tokens at now.
func (ks *keySet) oidcSigningKey(now time.Time) (jose.JSONWebKey, error) {
	cur, ok := ks.current(kindOIDC, now)
	if !ok {
		return jose.JSONWebKey{}, errors.New("no OpenID Connect signing key")
	}
	return ks.oidcJWK(&cur)
}

// oidcKeySet returns the public keys published at now: the signing key,
// a next key published ahead of use, and a previous key that still
// verifies.
func (ks *keySet) oidcKeySet(now time.Time) (jose.JSONWebKeySet, error) {
	var set jose.JSONWebKeySet
	for i := range ks.keys {
		k := &ks.keys[i]
		if k.kind != kindOIDC || !k.live(now) {
			continue
		}
		priv, err := ks.oidcJWK(k)
		if err != nil {
			return set, err
		}
		set.Keys = append(set.Keys, priv.Public())
	}
	return set, nil
}

func (ks *keySet) oidcJWK(k *storedKey) (jose.JSONWebKey, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(ks.open[k.id])
	if err != nil {
		return jose.JSONWebKey{}, fmt.Errorf("OpenID Connect key %s: %w", k.id, err)
	}
	priv, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return jose.JSONWebKey{}, fmt.Errorf("OpenID Connect key %s isn't ECDSA", k.id)
	}
	if _, err := priv.ECDH(); err != nil { // checks the curve point
		return jose.JSONWebKey{}, fmt.Errorf("OpenID Connect key %s: %w", k.id, err)
	}
	return jose.JSONWebKey{Key: priv, KeyID: k.id, Algorithm: string(jose.ES256), Use: "sig"}, nil
}

// checkpointKey returns the key that signs checkpoints at now.
func (ks *keySet) checkpointKey(now time.Time) (string, ed25519.PrivateKey, bool) {
	cur, ok := ks.current(kindCheckpoint, now)
	if !ok {
		return "", nil, false
	}
	return cur.id, ed25519.NewKeyFromSeed(ks.open[cur.id]), true
}

// checkpointPublicKeys returns every checkpoint key's public half, old
// ones included, so old checkpoints keep verifying.
func (ks *keySet) checkpointPublicKeys() map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{}
	for i := range ks.keys {
		k := &ks.keys[i]
		if k.kind == kindCheckpoint {
			pub, ok := ed25519.NewKeyFromSeed(ks.open[k.id]).Public().(ed25519.PublicKey)
			if ok {
				out[k.id] = pub
			}
		}
	}
	return out
}

// webhookSecrets returns the secrets that sign at now, newest first:
// during a rotation, both.
func (ks *keySet) webhookSecrets(now time.Time) [][]byte {
	var live []storedKey
	for i := range ks.keys {
		k := &ks.keys[i]
		if k.kind == kindWebhook && !now.Before(k.activeAt) && k.live(now) {
			live = append(live, *k)
		}
	}
	slices.SortFunc(live, func(a, b storedKey) int { return b.activeAt.Compare(a.activeAt) })
	out := make([][]byte, 0, len(live))
	for i := range live {
		out = append(out, ks.open[live[i].id])
	}
	return out
}

// auditKey returns the key from auth.WithAuditKey, or nil before the
// first start generated it.
func (ks *keySet) auditKey() []byte {
	for i := range ks.keys {
		if k := &ks.keys[i]; k.kind == kindAudit {
			return ks.open[k.id]
		}
	}
	return nil
}
