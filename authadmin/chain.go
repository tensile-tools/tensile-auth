package authadmin

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	auth "tensile.tools/auth"
)

// Defaults for [WithChainCheck].
const (
	DefaultChainCheckEvery = 5 * time.Minute
	chainCheckTimeout      = 2 * time.Minute
)

// Chain states in GET /v1/audit/chain.
const (
	chainVerified    = "verified"
	chainTampered    = "tampered"
	chainUnavailable = "unavailable"
)

// WithChainCheck sets how often GET /v1/audit/chain verifies the whole
// audit chain, and the trusted checkpoints to verify it against. The
// route answers from the last check and starts a new one in the
// background when the last is older than every, so reading the status
// never waits for a full verification after the first. checkpoints may be
// nil; otherwise it returns the heads of the checkpoints you trust, read
// from where you store them. The default checks every
// [DefaultChainCheckEvery] with no checkpoints.
func WithChainCheck(every time.Duration, checkpoints func(context.Context) ([]auth.ChainHead, error)) Option {
	return func(c *config) {
		c.chainEvery = every
		c.checkpoints = checkpoints
	}
}

// chainCheck holds the last verification of the audit chain.
type chainCheck struct {
	mu      sync.Mutex
	last    *chainJSON
	running bool
}

type chainJSON struct {
	Status          string    `json:"status"`
	VerifiedThrough int64     `json:"verified_through"`
	HeadHash        string    `json:"head_hash,omitempty"`
	Checkpoints     int       `json:"checkpoints"`
	CheckedAt       time.Time `json:"checked_at"`
	Message         string    `json:"message,omitempty"`
	// Unsealed and OldestUnsealedAt describe the events the check didn't
	// cover because they aren't sealed yet.
	Unsealed         int        `json:"unsealed"`
	OldestUnsealedAt *time.Time `json:"oldest_unsealed_at,omitempty"`
}

// getChain answers with the last check, and refreshes it when stale. The
// first request waits for a check.
func (h *handler) getChain(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	if _, err := query(r); err != nil {
		return err
	}
	c := &h.chain
	c.mu.Lock()
	last, now := c.last, h.svc.Runtime().Now()
	stale := last == nil || now.Sub(last.CheckedAt) >= h.chainEvery
	start := stale && !c.running
	if start {
		c.running = true
	}
	c.mu.Unlock()

	switch {
	case last == nil && start:
		last = h.runChainCheck(r.Context())
	case last == nil:
		// Another request is running the first check.
		last = &chainJSON{Status: chainUnavailable, CheckedAt: now, Message: "The first check of the audit chain is running. Try again in a minute."}
	case start:
		go h.runChainCheck(context.WithoutCancel(r.Context()))
	}
	h.send(r.Context(), w, last)
	return nil
}

// runChainCheck verifies the chain, stores the result, and returns it.
func (h *handler) runChainCheck(ctx context.Context) *chainJSON {
	ctx, cancel := context.WithTimeout(ctx, chainCheckTimeout)
	defer cancel()
	out := h.verifyChain(ctx)
	c := &h.chain
	c.mu.Lock()
	c.last, c.running = out, false
	c.mu.Unlock()
	return out
}

func (h *handler) verifyChain(ctx context.Context) *chainJSON {
	out := &chainJSON{CheckedAt: h.svc.Runtime().Now().UTC()}
	var heads []auth.ChainHead
	if h.checkpoints != nil {
		var err error
		if heads, err = h.checkpoints(ctx); err != nil {
			h.log.LogAttrs(ctx, slog.LevelError, "authadmin: reading checkpoints failed", slog.String("error", err.Error()))
			out.Status, out.Message = chainUnavailable, "Reading the trusted checkpoints failed. The server log has the error."
			return out
		}
	}
	out.Checkpoints = len(heads)
	// Count the unsealed tail first: an event sealed between the two
	// reads is then counted as unsealed rather than missed.
	n, oldest, uerr := h.svc.UnsealedAudit(ctx)
	if uerr != nil {
		h.log.LogAttrs(ctx, slog.LevelError, "authadmin: counting unsealed audit events failed", slog.String("error", uerr.Error()))
		out.Status, out.Message = chainUnavailable, "Counting the unsealed audit events failed. The server log has the error."
		return out
	}
	out.Unsealed = n
	if !oldest.IsZero() {
		at := oldest.UTC()
		out.OldestUnsealedAt = &at
	}
	head, err := h.svc.VerifyAudit(ctx, heads...)
	out.VerifiedThrough = head.Pos
	if head.Pos > 0 {
		out.HeadHash = hex.EncodeToString(head.Hash[:])
	}
	switch {
	case errors.Is(err, auth.ErrAuditTampered):
		h.log.LogAttrs(ctx, slog.LevelError, "authadmin: the audit chain doesn't verify", slog.String("error", err.Error()))
		out.Status, out.Message = chainTampered, err.Error()
	case err != nil:
		h.log.LogAttrs(ctx, slog.LevelError, "authadmin: verifying the audit chain failed", slog.String("error", err.Error()))
		out.Status, out.Message = chainUnavailable, "Verifying the audit chain failed. The server log has the error."
	default:
		out.Status = chainVerified
	}
	return out
}
