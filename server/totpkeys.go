package server

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"tensile.tools/auth/internal/seal"
)

// totpAAD is the additional data the totp package binds each secret to.
// TestResealedSecretsStillVerify fails if the two drift apart.
func totpAAD(user string) []byte { return []byte("tensile-auth/totp/" + user) }

// sealedKeyID reads the key ID from a sealed blob's header: a version
// byte, the ID's length, and the ID.
func sealedKeyID(blob []byte) string {
	if len(blob) < 2 || len(blob) < 2+int(blob[1]) {
		return ""
	}
	return string(blob[2 : 2+int(blob[1])])
}

type totpRow struct {
	user   string
	sealed []byte
}

func (db *database) totpRows(ctx context.Context) ([]totpRow, error) {
	var out []totpRow
	if db.kind == dbPostgres {
		rows, err := db.pool.Query(ctx, "SELECT user_id, sealed FROM auth_totp")
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var r totpRow
			if err := rows.Scan(&r.user, &r.sealed); err != nil {
				return nil, err
			}
			out = append(out, r)
		}
		return out, rows.Err()
	}
	rows, err := db.sql.QueryContext(ctx, "SELECT user_id, sealed FROM auth_totp")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r totpRow
		if err := rows.Scan(&r.user, &r.sealed); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// totpCounts returns how many TOTP secrets each key seals.
func (db *database) totpCounts(ctx context.Context) (map[string]int, error) {
	rows, err := db.totpRows(ctx)
	if err != nil {
		return nil, fmt.Errorf("counting TOTP secrets: %w", err)
	}
	counts := map[string]int{}
	for _, r := range rows {
		counts[sealedKeyID(r.sealed)]++
	}
	return counts, nil
}

// resealTOTP reseals every TOTP secret that ring's primary key doesn't
// seal, with compare-and-set, so a secret resealed or replaced meanwhile
// is left alone. It returns how many it resealed.
func (db *database) resealTOTP(ctx context.Context, ring seal.Keyring) (int, error) {
	rows, err := db.totpRows(ctx)
	if err != nil {
		return 0, fmt.Errorf("reading TOTP secrets: %w", err)
	}
	n := 0
	for _, r := range rows {
		if sealedKeyID(r.sealed) == ring.Primary {
			continue
		}
		plain, _, err := ring.Open(r.sealed, totpAAD(r.user))
		if err != nil {
			// A key this server hasn't loaded, from a rotation after it
			// started: a server that has it reseals the secret.
			continue
		}
		next, err := ring.Seal(plain, totpAAD(r.user))
		if err != nil {
			return n, err
		}
		if db.kind == dbPostgres {
			_, err = db.pool.Exec(ctx, "UPDATE auth_totp SET sealed = $1 WHERE user_id = $2 AND sealed = $3", next, r.user, r.sealed)
		} else {
			_, err = db.sql.ExecContext(ctx, "UPDATE auth_totp SET sealed = ? WHERE user_id = ? AND sealed = ?", next, r.user, r.sealed)
		}
		if err != nil {
			return n, fmt.Errorf("resealing a TOTP secret: %w", err)
		}
		n++
	}
	return n, nil
}

// resealEvery runs resealTOTP at start and then every interval until ctx
// ends. It reseals only while ring's primary is the current TOTP key, so
// a server that started before a rotation took effect never reseals a
// secret back under the older key.
func resealEvery(db *database, ks *keySet, ring seal.Keyring, interval time.Duration, log *slog.Logger) func(context.Context) {
	return func(ctx context.Context) {
		for {
			var n int
			var err error
			if cur, ok := ks.current(kindTOTP, time.Now()); ok && cur.id == ring.Primary {
				n, err = db.resealTOTP(ctx, ring)
			}
			switch {
			case err != nil && ctx.Err() == nil:
				log.LogAttrs(ctx, slog.LevelError, "resealing TOTP secrets failed; will retry", slog.String("error", err.Error()))
			case n > 0:
				log.LogAttrs(ctx, slog.LevelInfo, "resealed TOTP secrets under the current key", slog.Int("count", n), slog.String("key", ring.Primary))
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(interval):
			}
		}
	}
}
