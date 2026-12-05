package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"tensile.tools/auth/internal/token"
)

// WithDevTools turns on the development-only calls: [Service.DevAge] and
// [Service.DevRecoverySession], which authhttp.DevTools serves to the
// browser client's developer panel. Never use it in production:
// authhttp.Mux.Check refuses to start with it unless every origin is
// localhost.
func WithDevTools() Option { return func(s *Service) { s.devtools = true } }

// ErrDevToolsOff means a development-only call ran without [WithDevTools].
var ErrDevToolsOff = errors.New("auth: dev tools are off")

// DevTools reports whether [WithDevTools] is on.
func (r Runtime) DevTools() bool { return r.s.devtools }

// DevAge rotates the human session behind raw and moves when it
// authenticated back by d, so the session looks d older without waiting:
// for example, past the step-up window. It returns the new token.
func (s *Service) DevAge(ctx context.Context, raw string, d time.Duration) (Token, Principal, error) {
	if !s.devtools {
		return Token{}, Principal{}, ErrDevToolsOff
	}
	rec, match, err := s.lookup(ctx, raw, "dev age", lookupAuth)
	switch {
	case err != nil:
		return Token{}, Principal{}, err
	case rec.Kind != SessionHuman:
		return Token{}, Principal{}, ErrNotRotatable
	case match != MatchCurrent:
		return Token{}, Principal{}, ErrRotateConflict
	}
	secret, err := token.Generate(s.rand, s.brand, token.KindHumanSession)
	if err != nil {
		return Token{}, Principal{}, err
	}
	now := s.now()
	rec.AuthenticatedAt = rec.AuthenticatedAt.Add(-d)
	ev := Event{
		Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: EventSessionRotated, At: now, User: rec.User,
		Session: rec.ID, Detail: fmt.Sprintf("dev tools: aged by %v", d),
	}
	swap := Swap{
		Old: token.Hash(raw), Next: token.Hash(secret), GraceUntil: now, At: now,
		AuthenticatedAt: rec.AuthenticatedAt, Methods: rec.Methods,
	}
	if err := s.store.SwapToken(ctx, rec.ID, swap, ev); err != nil {
		return Token{}, Principal{}, storeErr("swap token", err)
	}
	s.emit(ctx, ev)
	rec.RotatedAt = now
	return newToken(secret, s.prefixLen), principalOf(&rec), nil
}

// DevRecoverySession starts a session for u as if they had signed in with
// a recovery code alone, to try recovery mode and its hold.
func (s *Service) DevRecoverySession(ctx context.Context, u UserID) (Token, Principal, error) {
	if !s.devtools {
		return Token{}, Principal{}, ErrDevToolsOff
	}
	proof := Proof{User: u, Method: MethodRecovery, Factor: "dev tools", At: s.now()}
	return s.StartSession(ctx, u, StartOptions{Proofs: []Proof{proof}, Device: "Dev tools"})
}
