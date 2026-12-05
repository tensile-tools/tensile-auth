package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	auth "tensile.tools/auth"
)

var _ auth.DeviceStore = (*Store)(nil)

const deviceColumns = `device_hash, user_hash, client, scopes, requester, created_at, expires_at,
	interval_us, last_polled_at, state, decided_at, user_id, session_id, granted, authenticated_at, methods`

// InsertDeviceCode implements [auth.DeviceStore].
func (s *Store) InsertDeviceCode(ctx context.Context, d auth.DeviceCode) error {
	scopes, err := encodeScopes(d.Scopes)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO auth_device_codes (
		device_hash, user_hash, client, scopes, requester, created_at, expires_at, interval_us, state)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.DeviceHash[:], d.UserHash[:], d.Client, scopes, d.Requester, micros(d.CreatedAt),
		micros(d.ExpiresAt), d.Interval.Microseconds(), auth.DevicePending); err != nil {
		return fmt.Errorf("sqlitestore: inserting device code: %w", err)
	}
	return nil
}

// DeviceByUserCode implements [auth.DeviceStore].
func (s *Store) DeviceByUserCode(ctx context.Context, userHash [32]byte, now time.Time) (auth.DeviceCode, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+deviceColumns+` FROM auth_device_codes
		WHERE user_hash = ? AND expires_at > ?`, userHash[:], micros(now))
	return scanDevice(row)
}

// DecideDeviceCode implements [auth.DeviceStore].
func (s *Store) DecideDeviceCode(ctx context.Context, userHash [32]byte, d auth.DeviceDecision, ev auth.Event) error {
	granted, err := encodeScopes(d.Granted)
	if err != nil {
		return err
	}
	methods, err := encodeJSON(methodsOrEmpty(d.Methods))
	if err != nil {
		return err
	}
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		var state auth.DeviceState
		err := tx.QueryRowContext(ctx, `SELECT state FROM auth_device_codes WHERE user_hash = ? AND expires_at > ?`,
			userHash[:], micros(d.At)).Scan(&state)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return auth.ErrNotFound
		case err != nil:
			return fmt.Errorf("sqlitestore: reading device code: %w", err)
		case state != auth.DevicePending:
			return auth.ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `UPDATE auth_device_codes SET state = ?, decided_at = ?, user_id = ?,
			session_id = ?, granted = ?, authenticated_at = ?, methods = ? WHERE user_hash = ?`,
			d.State, micros(d.At), d.User, d.Session, granted, nullMicros(d.AuthenticatedAt), methods,
			userHash[:]); err != nil {
			return fmt.Errorf("sqlitestore: deciding device code: %w", err)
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
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		var err error
		d, err = scanDevice(tx.QueryRowContext(ctx, `SELECT `+deviceColumns+` FROM auth_device_codes
			WHERE device_hash = ?`, deviceHash[:]))
		if err != nil {
			return err
		}
		switch {
		case !now.Before(d.ExpiresAt):
			expired = true
			_, err = tx.ExecContext(ctx, "DELETE FROM auth_device_codes WHERE device_hash = ?", deviceHash[:])
		case d.State != auth.DevicePending:
			_, err = tx.ExecContext(ctx, "DELETE FROM auth_device_codes WHERE device_hash = ?", deviceHash[:])
		default:
			_, err = tx.ExecContext(ctx, "UPDATE auth_device_codes SET last_polled_at = ? WHERE device_hash = ?",
				micros(now), deviceHash[:])
		}
		if err != nil {
			return fmt.Errorf("sqlitestore: recording device poll: %w", err)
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
	res, err := s.db.ExecContext(ctx, "DELETE FROM auth_device_codes WHERE expires_at < ?", micros(before))
	if err != nil {
		return 0, fmt.Errorf("sqlitestore: deleting expired device codes: %w", err)
	}
	n, err := res.RowsAffected()
	return int(n), err
}

func scanDevice(row scanner) (auth.DeviceCode, error) {
	var (
		d                          auth.DeviceCode
		deviceHash, userHash       []byte
		scopes, granted, methods   string
		created, expires, interval int64
		polled, decided, authAt    sql.NullInt64
	)
	err := row.Scan(&deviceHash, &userHash, &d.Client, &scopes, &d.Requester, &created, &expires, &interval,
		&polled, &d.State, &decided, &d.User, &d.Session, &granted, &authAt, &methods)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return auth.DeviceCode{}, auth.ErrNotFound
	case err != nil:
		return auth.DeviceCode{}, fmt.Errorf("sqlitestore: reading device code: %w", err)
	case len(deviceHash) != 32 || len(userHash) != 32:
		return auth.DeviceCode{}, errors.New("sqlitestore: device code has a malformed hash")
	}
	copy(d.DeviceHash[:], deviceHash)
	copy(d.UserHash[:], userHash)
	if d.Scopes, err = decodeScopes(scopes); err != nil {
		return auth.DeviceCode{}, err
	}
	if d.Granted, err = decodeScopes(granted); err != nil {
		return auth.DeviceCode{}, err
	}
	if d.Methods, err = decodeMethods(methods); err != nil {
		return auth.DeviceCode{}, err
	}
	if len(d.Methods) == 0 {
		d.Methods = nil
	}
	d.CreatedAt, d.ExpiresAt = fromMicros(created), fromMicros(expires)
	d.Interval = time.Duration(interval) * time.Microsecond
	d.LastPolledAt, d.DecidedAt, d.AuthenticatedAt = fromNullMicros(polled), fromNullMicros(decided), fromNullMicros(authAt)
	return d, nil
}
