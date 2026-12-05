package memstore

import (
	"context"
	"errors"
	"slices"
	"time"

	auth "tensile.tools/auth"
)

var _ auth.DeviceStore = (*Store)(nil)

var errDuplicateDevice = errors.New("memstore: duplicate device code")

// devicesLocked returns the device codes, keyed by device hash. The caller
// holds s.mu.
func (s *Store) devicesLocked() map[[32]byte]*auth.DeviceCode {
	if s.devices == nil {
		s.devices = map[[32]byte]*auth.DeviceCode{}
	}
	return s.devices
}

// InsertDeviceCode implements [auth.DeviceStore].
func (s *Store) InsertDeviceCode(_ context.Context, d auth.DeviceCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	codes := s.devicesLocked()
	if _, dup := codes[d.DeviceHash]; dup || s.byUserCodeLocked(d.UserHash) != nil {
		return errDuplicateDevice
	}
	c := cloneDevice(&d)
	codes[d.DeviceHash] = &c
	return nil
}

func (s *Store) byUserCodeLocked(h [32]byte) *auth.DeviceCode {
	for _, d := range s.devicesLocked() {
		if d.UserHash == h {
			return d
		}
	}
	return nil
}

// DeviceByUserCode implements [auth.DeviceStore].
func (s *Store) DeviceByUserCode(_ context.Context, userHash [32]byte, now time.Time) (auth.DeviceCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.byUserCodeLocked(userHash)
	if d == nil || !now.Before(d.ExpiresAt) {
		return auth.DeviceCode{}, auth.ErrNotFound
	}
	return cloneDevice(d), nil
}

// DecideDeviceCode implements [auth.DeviceStore].
func (s *Store) DecideDeviceCode(_ context.Context, userHash [32]byte, dec auth.DeviceDecision, ev auth.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.byUserCodeLocked(userHash)
	switch {
	case d == nil || !dec.At.Before(d.ExpiresAt):
		return auth.ErrNotFound
	case d.State != auth.DevicePending:
		return auth.ErrConflict
	}
	d.State, d.DecidedAt, d.User, d.Session = dec.State, dec.At, dec.User, dec.Session
	d.Granted, d.AuthenticatedAt, d.Methods = slices.Clone(dec.Granted), dec.AuthenticatedAt, slices.Clone(dec.Methods)
	s.appendEvent(ev)
	return nil
}

// PollDeviceCode implements [auth.DeviceStore].
func (s *Store) PollDeviceCode(_ context.Context, deviceHash [32]byte, now time.Time) (auth.DeviceCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	codes := s.devicesLocked()
	d, ok := codes[deviceHash]
	if !ok {
		return auth.DeviceCode{}, auth.ErrNotFound
	}
	if !now.Before(d.ExpiresAt) {
		delete(codes, deviceHash)
		return auth.DeviceCode{}, auth.ErrNotFound
	}
	out := cloneDevice(d)
	if d.State != auth.DevicePending {
		delete(codes, deviceHash)
		return out, nil
	}
	d.LastPolledAt = now
	return out, nil
}

// DeleteExpiredDeviceCodes implements [auth.DeviceStore].
func (s *Store) DeleteExpiredDeviceCodes(_ context.Context, before time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	codes := s.devicesLocked()
	n := 0
	for h, d := range codes {
		if d.ExpiresAt.Before(before) {
			delete(codes, h)
			n++
		}
	}
	return n, nil
}

func cloneDevice(d *auth.DeviceCode) auth.DeviceCode {
	out := *d
	out.Scopes = slices.Clone(d.Scopes)
	out.Granted = slices.Clone(d.Granted)
	out.Methods = slices.Clone(d.Methods)
	return out
}
