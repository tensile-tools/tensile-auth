package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	auth "tensile.tools/auth"
)

var _ auth.DeviceStore = (*Store)(nil)

const deviceColumns = `device_hash, user_hash, client, scopes, requester, created_at, expires_at,
	interval_us, last_polled_at, state, decided_at, user_id, session_id, granted, authenticated_at, methods`

// InsertDeviceCode implements [auth.DeviceStore].
func (s *Store) InsertDeviceCode(ctx context.Context, d auth.DeviceCode) error {
	if _, err := s.db.Exec(ctx, `INSERT INTO auth_device_codes (
		device_hash, user_hash, client, scopes, requester, created_at, expires_at, interval_us, state)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		d.DeviceHash[:], d.UserHash[:], d.Client, scopes(d.Scopes), d.Requester, d.CreatedAt, d.ExpiresAt,
		d.Interval.Microseconds(), int16(auth.DevicePending)); err != nil {
		return fmt.Errorf("pgstore: inserting device code: %w", err)
	}
	return nil
}

// DeviceByUserCode implements [auth.DeviceStore].
func (s *Store) DeviceByUserCode(ctx context.Context, userHash [32]byte, now time.Time) (auth.DeviceCode, error) {
	return scanDevice(s.db.QueryRow(ctx, `SELECT `+deviceColumns+` FROM auth_device_codes
		WHERE user_hash = $1 AND expires_at > $2`, userHash[:], now))
}

// DecideDeviceCode implements [auth.DeviceStore].
func (s *Store) DecideDeviceCode(ctx context.Context, userHash [32]byte, d auth.DeviceDecision, ev auth.Event) error {
	return inTx(ctx, s.db, func(tx pgx.Tx) error {
		var state int16
		err := tx.QueryRow(ctx, `SELECT state FROM auth_device_codes WHERE user_hash = $1 AND expires_at > $2
			FOR UPDATE`, userHash[:], d.At).Scan(&state)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return auth.ErrNotFound
		case err != nil:
			return fmt.Errorf("pgstore: reading device code: %w", err)
		case state != int16(auth.DevicePending):
			return auth.ErrConflict
		}
		if _, err := tx.Exec(ctx, `UPDATE auth_device_codes SET state = $1, decided_at = $2, user_id = $3,
			session_id = $4, granted = $5, authenticated_at = $6, methods = $7 WHERE user_hash = $8`,
			int16(d.State), d.At, string(d.User), string(d.Session), scopes(d.Granted), nullTime(d.AuthenticatedAt),
			methodStrings(d.Methods), userHash[:]); err != nil {
			return fmt.Errorf("pgstore: deciding device code: %w", err)
		}
		return insertEvent(ctx, tx, &ev)
	})
}

// PollDeviceCode implements [auth.DeviceStore].
func (s *Store) PollDeviceCode(ctx context.Context, deviceHash [32]byte, now time.Time) (auth.DeviceCode, error) {
	var (
		d       auth.DeviceCode
		expired bool
	)
	err := inTx(ctx, s.db, func(tx pgx.Tx) error {
		var err error
		d, err = scanDevice(tx.QueryRow(ctx, `SELECT `+deviceColumns+` FROM auth_device_codes
			WHERE device_hash = $1 FOR UPDATE`, deviceHash[:]))
		if err != nil {
			return err
		}
		switch {
		case !now.Before(d.ExpiresAt):
			expired = true
			_, err = tx.Exec(ctx, "DELETE FROM auth_device_codes WHERE device_hash = $1", deviceHash[:])
		case d.State != auth.DevicePending:
			_, err = tx.Exec(ctx, "DELETE FROM auth_device_codes WHERE device_hash = $1", deviceHash[:])
		default:
			_, err = tx.Exec(ctx, "UPDATE auth_device_codes SET last_polled_at = $1 WHERE device_hash = $2",
				now, deviceHash[:])
		}
		if err != nil {
			return fmt.Errorf("pgstore: recording device poll: %w", err)
		}
		return nil
	})
	switch {
	case err != nil:
		return auth.DeviceCode{}, err
	case expired:
		return auth.DeviceCode{}, auth.ErrNotFound
	}
	return d, nil
}

// DeleteExpiredDeviceCodes implements [auth.DeviceStore].
func (s *Store) DeleteExpiredDeviceCodes(ctx context.Context, before time.Time) (int, error) {
	tag, err := s.db.Exec(ctx, "DELETE FROM auth_device_codes WHERE expires_at < $1", before)
	if err != nil {
		return 0, fmt.Errorf("pgstore: deleting expired device codes: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

func scanDevice(row pgx.Row) (auth.DeviceCode, error) {
	var (
		d                    auth.DeviceCode
		deviceHash, userHash []byte
		interval             int64
		state                int16
		user, session        string
		polled, decided      *time.Time
		authAt               *time.Time
		methods              []string
	)
	err := row.Scan(&deviceHash, &userHash, &d.Client, &d.Scopes, &d.Requester, &d.CreatedAt, &d.ExpiresAt,
		&interval, &polled, &state, &decided, &user, &session, &d.Granted, &authAt, &methods)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return auth.DeviceCode{}, auth.ErrNotFound
	case err != nil:
		return auth.DeviceCode{}, fmt.Errorf("pgstore: reading device code: %w", err)
	case len(deviceHash) != 32 || len(userHash) != 32:
		return auth.DeviceCode{}, errors.New("pgstore: device code has a malformed hash")
	}
	copy(d.DeviceHash[:], deviceHash)
	copy(d.UserHash[:], userHash)
	switch state {
	case 1:
		d.State = auth.DevicePending
	case 2:
		d.State = auth.DeviceApproved
	case 3:
		d.State = auth.DeviceDenied
	default:
		return auth.DeviceCode{}, fmt.Errorf("pgstore: device code has unknown state %d", state)
	}
	d.User, d.Session = auth.UserID(user), auth.SessionID(session)
	d.Interval = time.Duration(interval) * time.Microsecond
	d.LastPolledAt, d.DecidedAt, d.AuthenticatedAt = deref(polled), deref(decided), deref(authAt)
	d.Methods = toMethods(methods)
	return d, nil
}
