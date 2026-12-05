package auth

import (
	"context"
	"time"
)

// DeviceStore persists OAuth device codes (RFC 8628) between the request
// on the device and the human's decision in a browser. The oauth package
// uses it. Implementations must make each method atomic, and must pass
// storetest.RunDevices.
type DeviceStore interface {
	// InsertDeviceCode stores a new, pending device code.
	InsertDeviceCode(ctx context.Context, d DeviceCode) error

	// DeviceByUserCode returns the device code whose user code hashes to
	// userHash, or ErrNotFound when there is none or it expired at now.
	DeviceByUserCode(ctx context.Context, userHash [32]byte, now time.Time) (DeviceCode, error)

	// DecideDeviceCode records the human's decision on a pending device
	// code that hasn't expired at d.At, and appends ev in the same
	// transaction. It returns ErrNotFound when the code is missing or
	// expired, and ErrConflict when it was already decided.
	DecideDeviceCode(ctx context.Context, userHash [32]byte, d DeviceDecision, ev Event) error

	// PollDeviceCode records a poll from the device at now and returns the
	// code, with LastPolledAt set to the previous poll. When the code is
	// approved or denied, the same operation deletes it, so the decision
	// is returned to at most one poll. It returns ErrNotFound when the
	// code is missing or expired at now, and deletes an expired code.
	PollDeviceCode(ctx context.Context, deviceHash [32]byte, now time.Time) (DeviceCode, error)

	// DeleteExpiredDeviceCodes deletes codes that expired before the given
	// time and returns how many were deleted.
	DeleteExpiredDeviceCodes(ctx context.Context, before time.Time) (int, error)
}

// DeviceState is the state of a device code.
type DeviceState uint8

// Device code states.
const (
	DevicePending DeviceState = iota + 1
	DeviceApproved
	DeviceDenied
)

// DeviceCode is the stored form of an OAuth device authorization request.
// Only hashes of the device code and the user code are stored.
type DeviceCode struct {
	DeviceHash [32]byte
	UserHash   [32]byte
	// Client is the OAuth client that asked.
	Client string
	// Scopes the client asked for.
	Scopes []string
	// Requester is the client key of the device that asked, set with
	// [WithClient], to show on the approval page.
	Requester    string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	Interval     time.Duration
	LastPolledAt time.Time // zero before the first poll
	State        DeviceState

	// The decision, set once State isn't DevicePending.
	DecidedAt time.Time
	// User and Session are the human and the session that decided.
	User    UserID
	Session SessionID
	// Granted, AuthenticatedAt, and Methods are the approving session's,
	// for the tokens issued when the device next polls.
	Granted         []string
	AuthenticatedAt time.Time
	Methods         []Method
}

// DeviceDecision is a human's decision on a device code, for
// [DeviceStore.DecideDeviceCode].
type DeviceDecision struct {
	State           DeviceState // DeviceApproved or DeviceDenied
	At              time.Time
	User            UserID
	Session         SessionID
	Granted         []string
	AuthenticatedAt time.Time
	Methods         []Method
}

// Audit event kinds for device codes. Session is the human session that
// decided, and Factor the OAuth client.
const (
	EventDeviceApproved EventKind = "device_approved"
	EventDeviceDenied   EventKind = "device_denied"
)
