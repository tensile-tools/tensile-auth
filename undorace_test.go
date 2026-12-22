package auth_test

import (
	"context"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

type hookStore struct {
	*memstore.Store
	hook func()
}

// ListCredentials runs the hook once: the moment between the undo's
// session pass and its factor pass.
func (h *hookStore) ListCredentials(ctx context.Context, u auth.UserID) ([]auth.CredentialRecord, error) {
	if fn := h.hook; fn != nil {
		h.hook = nil
		fn()
	}
	return h.Store.ListCredentials(ctx, u)
}

// A session that a passkey added since the recovery starts while the undo
// runs, after the pass over sessions, ends too.
func TestUndoRecoveryEndsSessionsStartedDuringIt(t *testing.T) {
	t.Parallel()
	st := &hookStore{Store: memstore.New()}
	c := &clock{now: t0}
	svc, err := auth.New(st, auth.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	_, old, err := svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{passkeyProof("alice", c.Now())}})
	if err != nil {
		t.Fatal(err)
	}
	c.Advance(time.Minute)
	_, rec, err := svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{{User: "alice", Method: auth.MethodRecovery, Factor: "recovery", At: c.Now()}}})
	if err != nil {
		t.Fatal(err)
	}
	ev := auth.Event{Kind: auth.EventPasskeyAdded, At: c.Now(), User: "alice"}
	if err = st.InsertCredential(ctx, auth.CredentialRecord{ID: []byte("mallory"), User: "alice", CreatedAt: c.Now()}, false, ev); err != nil {
		t.Fatal(err)
	}
	var raced auth.Token
	st.hook = func() {
		var serr error
		if raced, _, serr = svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{passkeyProof("alice", c.Now())}}); serr != nil {
			t.Error(serr)
		}
	}
	if _, err = svc.UndoRecovery(ctx, old, rec.Session); err != nil {
		t.Fatal(err)
	}
	if p, err := svc.Authenticate(ctx, raced.Reveal()); err == nil {
		t.Fatalf("a session started with the removed passkey survives the undo: %s", p.Session)
	}
}
