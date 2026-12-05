package auth_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

// tamperStore changes what ChainEvents returns, as someone with write
// access to the database might.
type tamperStore struct {
	*memstore.Store
	tamper func([]auth.Event) []auth.Event
}

func (s *tamperStore) ChainEvents(ctx context.Context, after int64, limit int) ([]auth.Event, error) {
	evs, err := s.Store.ChainEvents(ctx, after, limit)
	if err != nil || s.tamper == nil {
		return evs, err
	}
	return s.tamper(evs), nil
}

func newChainFixture(t *testing.T) (*auth.Service, *tamperStore) {
	t.Helper()
	store := &tamperStore{Store: memstore.New()}
	svc, err := auth.New(store)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []auth.UserID{"alice", "bob", "carol"} {
		_, p, err := svc.StartSession(t.Context(), u, auth.StartOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.Revoke(t.Context(), p.Session); err != nil {
			t.Fatal(err)
		}
	}
	return svc, store
}

func TestAuditChainSealsAndVerifies(t *testing.T) {
	t.Parallel()
	svc, _ := newChainFixture(t)
	n, err := svc.SealAudit(t.Context())
	if err != nil || n != 6 {
		t.Fatalf("SealAudit = %d, %v; want 6", n, err)
	}
	head, err := svc.VerifyAudit(t.Context())
	if err != nil || head.Pos != 6 {
		t.Fatalf("VerifyAudit = %+v, %v", head, err)
	}
	// New events extend the chain from the same head.
	if _, _, err = svc.StartSession(t.Context(), "dave", auth.StartOptions{}); err != nil {
		t.Fatal(err)
	}
	if n, err = svc.SealAudit(t.Context()); err != nil || n != 1 {
		t.Fatalf("second SealAudit = %d, %v", n, err)
	}
	if head, err = svc.VerifyAudit(t.Context(), head); err != nil || head.Pos != 7 {
		t.Fatalf("VerifyAudit against the earlier head = %+v, %v", head, err)
	}
}

func TestAuditChainDetectsTampering(t *testing.T) {
	t.Parallel()
	cases := map[string]func([]auth.Event) []auth.Event{
		"edited field": func(evs []auth.Event) []auth.Event {
			evs[2].User = "mallory"
			return evs
		},
		"deleted event": func(evs []auth.Event) []auth.Event { return append(evs[:3:3], evs[4:]...) },
		"swapped order": func(evs []auth.Event) []auth.Event {
			evs[1], evs[2] = evs[2], evs[1]
			return evs
		},
		"moved time": func(evs []auth.Event) []auth.Event {
			evs[0].At = evs[0].At.Add(-time.Hour)
			return evs
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			svc, store := newChainFixture(t)
			if _, err := svc.SealAudit(t.Context()); err != nil {
				t.Fatal(err)
			}
			store.tamper = tamper
			if _, err := svc.VerifyAudit(t.Context()); !errors.Is(err, auth.ErrAuditTampered) {
				t.Fatalf("VerifyAudit = %v, want ErrAuditTampered", err)
			}
		})
	}
}

func TestCheckpointsCatchARebuiltChain(t *testing.T) {
	t.Parallel()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	realSvc, _ := newChainFixture(t)
	cp, err := realSvc.Checkpoint(t.Context(), key)
	if err != nil || cp.Head.Pos != 6 || !cp.Verify(pub) {
		t.Fatalf("Checkpoint = %+v, %v (verifies: %v)", cp, err, cp.Verify(pub))
	}
	// A forged checkpoint or a changed head fails verification.
	forged := cp
	forged.Head.Hash[0] ^= 1
	if forged.Verify(pub) {
		t.Fatal("a checkpoint with a changed hash verified")
	}
	// Someone with database access rebuilds a different, valid chain. It
	// verifies on its own, but not against the checkpoint kept off-box.
	rebuilt, _ := newChainFixture(t)
	if _, _, err = rebuilt.StartSession(t.Context(), "mallory", auth.StartOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err = rebuilt.SealAudit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err = rebuilt.VerifyAudit(t.Context()); err != nil {
		t.Fatalf("the rebuilt chain should be self-consistent: %v", err)
	}
	if _, err = rebuilt.VerifyAudit(t.Context(), cp.Head); !errors.Is(err, auth.ErrAuditTampered) {
		t.Fatalf("VerifyAudit against the real checkpoint = %v, want ErrAuditTampered", err)
	}
	// The next checkpoint refuses to sign the rebuilt chain...
	if _, err = rebuilt.Checkpoint(t.Context(), key, cp); !errors.Is(err, auth.ErrAuditTampered) {
		t.Fatalf("Checkpoint over a rebuilt chain = %v, want ErrAuditTampered", err)
	}
	// ...and a forged earlier checkpoint isn't trusted.
	if _, err = realSvc.Checkpoint(t.Context(), key, forged); !errors.Is(err, auth.ErrAuditTampered) {
		t.Fatalf("Checkpoint trusting a forged checkpoint = %v, want ErrAuditTampered", err)
	}
	// The real chain extends its checkpoint.
	if _, _, err = realSvc.StartSession(t.Context(), "erin", auth.StartOptions{}); err != nil {
		t.Fatal(err)
	}
	next, err := realSvc.Checkpoint(t.Context(), key, cp)
	if err != nil || next.Head.Pos != 7 || !next.Verify(pub) {
		t.Fatalf("next checkpoint = %+v, %v", next, err)
	}
	// A chain cut short before a checkpoint is caught too.
	short, _ := newChainFixture(t)
	if _, err = short.SealAudit(t.Context()); err != nil {
		t.Fatal(err)
	}
	ahead := auth.ChainHead{Pos: 100}
	if _, err = short.VerifyAudit(t.Context(), ahead); !errors.Is(err, auth.ErrAuditTampered) {
		t.Fatalf("VerifyAudit with a checkpoint past the end = %v, want ErrAuditTampered", err)
	}
	if _, err = realSvc.Checkpoint(t.Context(), ed25519.PrivateKey{1}); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("Checkpoint with a bad key = %v", err)
	}
}

func TestRunSealsTheAuditLog(t *testing.T) {
	t.Parallel()
	limits := auth.DefaultFailureLimits()
	limits.Window = 20 * time.Millisecond
	store := memstore.New()
	svc, err := auth.New(store, auth.WithFailureLimits(limits))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = svc.StartSession(t.Context(), "alice", auth.StartOptions{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { svc.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		chain, err := store.ChainEvents(t.Context(), 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(chain) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Run didn't seal the audit log")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestUnsealedAuditReportsTheTail(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, p := f.human(t, "alice")
	f.clock.Advance(time.Minute)
	if err := f.svc.Revoke(ctx, p.Session); err != nil {
		t.Fatal(err)
	}
	n, oldest, err := f.svc.UnsealedAudit(ctx)
	if err != nil || n != 2 || !oldest.Equal(t0) {
		t.Fatalf("UnsealedAudit before a seal = %d, %v, %v; want 2, %v", n, oldest, err, t0)
	}
	// VerifyAudit never seals, so it never vouches for these events.
	if head, verr := f.svc.VerifyAudit(ctx); verr != nil || head.Pos != 0 {
		t.Fatalf("VerifyAudit before a seal = %+v, %v; want the empty chain", head, verr)
	}
	if n, _, err = f.svc.UnsealedAudit(ctx); err != nil || n != 2 {
		t.Fatalf("UnsealedAudit after VerifyAudit = %d, %v; want 2", n, err)
	}
	if _, err = f.svc.SealAudit(ctx); err != nil {
		t.Fatal(err)
	}
	if n, oldest, err = f.svc.UnsealedAudit(ctx); err != nil || n != 0 || !oldest.IsZero() {
		t.Fatalf("UnsealedAudit after a seal = %d, %v, %v; want 0", n, oldest, err)
	}
}
