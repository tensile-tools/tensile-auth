package auth_test

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

var fullNeed = auth.Need{Action: "app.full", Assurance: auth.AssuranceMulti, Human: true}

// addRecoveryCodes stores a set of recovery codes for user, and confirms
// it when confirm is set.
func (f *fixture) addRecoveryCodes(t *testing.T, user auth.UserID, confirm bool) {
	t.Helper()
	ctx := t.Context()
	hashes := [][32]byte{sha256.Sum256([]byte(user + "-1")), sha256.Sum256([]byte(user + "-2"))}
	ev := auth.Event{Kind: auth.EventRecoveryCodesCreated, At: f.clock.Now(), User: user, Count: len(hashes)}
	if err := f.store.ReplaceRecoveryCodes(ctx, user, hashes, ev); err != nil {
		t.Fatal(err)
	}
	if confirm {
		if err := f.store.RecordEvent(ctx, auth.Event{Kind: auth.EventRecoveryCodesConfirmed, At: f.clock.Now(), User: user}); err != nil {
			t.Fatal(err)
		}
	}
}

// denied returns the access_denied events in the store.
func (f *fixture) denied(t *testing.T) []auth.Event {
	t.Helper()
	f.svc.FlushFailures(t.Context())
	evs, err := f.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventAccessDenied}, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

func (f *fixture) passkeySession(t *testing.T, user auth.UserID) auth.Principal {
	t.Helper()
	_, p, err := f.svc.StartSession(t.Context(), user, auth.StartOptions{Proofs: []auth.Proof{passkeyProof(user, f.clock.Now())}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRecoveryGateHoldsFullSessions(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, requireCodes := range []bool{false, true} {
		f := newFixture(t, auth.WithRecoveryGate(auth.RecoveryGate{RequireCodes: requireCodes}))
		// A passkey session is multi-factor, but the account has no
		// recovery path: every need at AssuranceMulti is refused, and the
		// session can still reach needs below it.
		f.addPasskey(t, "alice")
		p := f.passkeySession(t, "alice")
		for _, n := range []auth.Need{fullNeed, auth.NeedClaimAgent, auth.NeedSignupOverride} {
			var r *auth.Refusal
			if err := f.svc.Require(ctx, p, n); !errors.As(err, &r) || r.Code != auth.CodeSetupIncomplete {
				t.Fatalf("RequireCodes %v, %s without a recovery path: err = %v, want setup_incomplete", requireCodes, n.Action, err)
			}
			if f.svc.Meets(ctx, p, n) {
				t.Fatalf("Meets %s without a recovery path", n.Action)
			}
		}
		if err := f.svc.Require(ctx, p, freshNeed); err != nil {
			t.Fatalf("a need below AssuranceMulti under the gate: %v", err)
		}
		if evs := f.denied(t); len(evs) == 0 || evs[len(evs)-1].Reason != auth.ReasonSetupIncomplete {
			t.Fatalf("the refusal wasn't recorded with setup_incomplete: %+v", evs)
		}
		if prob := auth.Describe(&auth.Refusal{Code: auth.CodeSetupIncomplete, Need: fullNeed}); prob.Status != 403 || prob.Title != "Finish setting up your account" {
			t.Fatalf("problem = %+v", prob)
		}
		// Unconfirmed codes aren't a recovery path.
		f.addRecoveryCodes(t, "alice", false)
		if err := f.svc.Require(ctx, p, fullNeed); err == nil {
			t.Fatal("unconfirmed recovery codes opened the gate")
		}
		// A second passkey counts only without RequireCodes.
		ev := auth.Event{Kind: auth.EventPasskeyAdded, At: f.clock.Now(), User: "alice"}
		if err := f.store.InsertCredential(ctx, auth.CredentialRecord{ID: []byte("cred-2"), User: "alice", CreatedAt: f.clock.Now()}, false, ev); err != nil {
			t.Fatal(err)
		}
		if err := f.svc.Require(ctx, p, fullNeed); (err == nil) == requireCodes {
			t.Fatalf("RequireCodes %v with two passkeys: err = %v", requireCodes, err)
		}
		f.addRecoveryCodes(t, "alice", true)
		if err := f.svc.Require(ctx, p, fullNeed); err != nil {
			t.Fatalf("RequireCodes %v with confirmed codes: %v", requireCodes, err)
		}
	}
	// Recovery codes alone, with no second factor, never open it.
	f := newFixture(t, auth.WithRecoveryGate(auth.RecoveryGate{}))
	f.addRecoveryCodes(t, "bob", true)
	_, p, err := f.svc.StartSession(ctx, "bob", auth.StartOptions{Proofs: []auth.Proof{passwordProof("bob", f.clock.Now()), totpProof("bob", f.clock.Now())}})
	if err != nil {
		t.Fatal(err)
	}
	if setup, serr := f.svc.Setup(ctx, "bob"); serr != nil || setup.SecondFactor() {
		t.Fatalf("Setup = %+v, %v", setup, serr)
	}
	if err = f.svc.Require(ctx, p, fullNeed); err == nil {
		t.Fatal("a multi-factor session without a stored second factor opened the gate")
	}
	// Without a gate, nothing changes.
	plain := newFixture(t)
	plain.addPasskey(t, "carol")
	if err = plain.svc.Require(ctx, plain.passkeySession(t, "carol"), fullNeed); err != nil {
		t.Fatalf("no gate: %v", err)
	}
}

func TestNewRecoveryCodesNeedConfirming(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newFixture(t, auth.WithRecoveryGate(auth.RecoveryGate{RequireCodes: true}))
	f.addPasskey(t, "alice")
	f.addRecoveryCodes(t, "alice", true)
	p := f.passkeySession(t, "alice")
	if err := f.svc.Require(ctx, p, fullNeed); err != nil {
		t.Fatal(err)
	}
	f.addRecoveryCodes(t, "alice", false)
	if err := f.svc.Require(ctx, p, fullNeed); err == nil {
		t.Fatal("a new, unconfirmed set kept the gate open")
	}
}

func TestRecoveryGateFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc, err := auth.New(brokenFactors{memstore.New()}, auth.WithRecoveryGate(auth.RecoveryGate{}))
	if err != nil {
		t.Fatal(err)
	}
	_, p, err := svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{passkeyProof("alice", time.Now())}})
	if err != nil {
		t.Fatal(err)
	}
	var r *auth.Refusal
	if err = svc.Require(ctx, p, fullNeed); !errors.Is(err, errBroken) || errors.As(err, &r) {
		t.Fatalf("Require under the gate with a broken store: err = %v, want the store error", err)
	}
	if svc.Meets(ctx, p, fullNeed) {
		t.Fatal("Meets is true under the gate with a broken store")
	}
}
