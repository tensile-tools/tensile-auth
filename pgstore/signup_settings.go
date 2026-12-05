package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	auth "tensile.tools/auth"
)

var _ auth.SignupSettingsStore = (*Store)(nil)

// SignupOverride implements [auth.SignupSettingsStore].
func (s *Store) SignupOverride(ctx context.Context) (auth.SignupOverride, int64, error) {
	var (
		raw     []byte
		version int64
	)
	err := s.db.QueryRow(ctx, "SELECT override, version FROM auth_signup_settings WHERE id = 1").Scan(&raw, &version)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return auth.SignupOverride{}, 0, nil
	case err != nil:
		return auth.SignupOverride{}, 0, fmt.Errorf("pgstore: reading the signup override: %w", err)
	}
	var o auth.SignupOverride
	if err := json.Unmarshal(raw, &o); err != nil {
		return auth.SignupOverride{}, 0, fmt.Errorf("pgstore: decoding the signup override: %w", err)
	}
	return o, version, nil
}

// PutSignupOverride implements [auth.SignupSettingsStore]. The version
// check and the write are one statement, so concurrent changes can't both
// succeed.
func (s *Store) PutSignupOverride(ctx context.Context, o auth.SignupOverride, version int64, ev auth.Event) (int64, error) {
	raw, err := json.Marshal(o)
	if err != nil {
		return 0, fmt.Errorf("pgstore: encoding the signup override: %w", err)
	}
	next := version + 1
	txErr := inTx(ctx, s.db, func(tx pgx.Tx) error {
		// Version 0 means no override is stored yet: insert, and fail if a
		// row appeared. Any other version must match the stored row.
		query := `UPDATE auth_signup_settings SET version = $1, override = $2, updated_at = $3
			WHERE id = 1 AND version = $4`
		if version == 0 {
			query = `INSERT INTO auth_signup_settings (id, version, override, updated_at)
				SELECT 1, $1, $2, $3 WHERE $4::bigint = 0 ON CONFLICT (id) DO NOTHING`
		}
		tag, err := tx.Exec(ctx, query, next, raw, ev.At, version)
		if err != nil {
			return fmt.Errorf("pgstore: storing the signup override: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return auth.ErrConflict
		}
		ev.Count = int(next)
		return insertEvent(ctx, tx, &ev)
	})
	if txErr != nil {
		return 0, txErr
	}
	return next, nil
}
