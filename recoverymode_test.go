package auth_test

import (
	"errors"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// recoverWith signs alice in with one of her recovery codes and returns the
// session's token and principal.
func recoverWith(t *testing.T, f *fixture, code string, check func(string) (auth.Proof, error)) (auth.Token, auth.Principal) {
	t.Helper()
	proof, err := check(code)
	if err != nil {
		t.Fatal(err)
	}
	tok, p, err := f.svc.StartSession(t.Context(), "alice", auth.StartOptions{Scopes: []string{"repo"}, Proofs: []auth.Proof{proof}})
	if err != nil {
		t.Fatal(err)
	}
	return tok, p
}

func TestRecoveryHoldsCredentialMinting(t *testing.T) {
	t.Parallel()
	f, codes, list := recoveryFixture(t, false)
	ctx := t.Context()
	beforeTok, _, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"repo"}, Proofs: []auth.Proof{passkeyProof("alice", t0)}})
	if err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(time.Minute)
	tok, _ := recoverWith(t, f, list[0], func(c string) (auth.Proof, error) { return codes.Check(ctx, c) })
	// Both the recovered session, now with a passkey, and a session from
	// before the recovery are held.
	steppedTok, stepped, err := f.svc.StepUp(ctx, tok.Reveal(), passkeyProof("alice", f.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	_, before, err := f.svc.StepUp(ctx, beforeTok.Reveal(), passkeyProof("alice", f.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]auth.Principal{"recovered": stepped, "earlier": before} {
		_, _, perr := f.svc.CreatePAT(ctx, p, auth.PATSpec{Name: "ci", Scopes: []string{"repo"}})
		var r *auth.Refusal
		if !errors.As(perr, &r) || r.Code != auth.CodeRecoveryHold || r.RetryAfter <= 0 || r.RetryAfter > auth.DefaultRecoveryHold {
			t.Fatalf("%s session: CreatePAT err = %v, want a recovery hold", name, perr)
		}
		if d := auth.Describe(perr); d.RetryAfter == 0 || d.Challenge != nil {
			t.Fatalf("%s session: problem = %+v, want retry_after and no challenge", name, d)
		}
	}
	if denied := f.stored(t, auth.EventAccessDenied); denied[len(denied)-1].Reason != auth.ReasonRecoveryHold {
		t.Fatalf("last denial = %+v, want recovery_hold", denied[len(denied)-1])
	}
	f.clock.Advance(auth.DefaultRecoveryHold)
	_, fresh, err := f.svc.StepUp(ctx, steppedTok.Reveal(), passkeyProof("alice", f.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.CreatePAT(ctx, fresh, auth.PATSpec{Name: "ci", Scopes: []string{"repo"}}); err != nil {
		t.Fatalf("CreatePAT after the hold: %v", err)
	}
}

func TestRecoveryHoldCanBeTurnedOff(t *testing.T) {
	t.Parallel()
	if _, err := auth.New(newFixture(t).store, auth.WithRecoveryHold(-time.Second)); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("a negative hold: err = %v", err)
	}
	f, codes, list := recoveryFixture(t, false, auth.WithRecoveryHold(0))
	ctx := t.Context()
	tok, _ := recoverWith(t, f, list[0], func(c string) (auth.Proof, error) { return codes.Check(ctx, c) })
	_, p, err := f.svc.StepUp(ctx, tok.Reveal(), passkeyProof("alice", f.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.CreatePAT(ctx, p, auth.PATSpec{Name: "ci", Scopes: []string{"repo"}}); err != nil {
		t.Fatalf("CreatePAT with the hold off: %v", err)
	}
}

func TestUndoRecoveryReversesEverything(t *testing.T) {
	t.Parallel()
	f, codes, list := recoveryFixture(t, false)
	ctx := t.Context()
	oldTok, _, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"repo"}, Proofs: []auth.Proof{passkeyProof("alice", t0)}})
	if err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(time.Minute)
	recTok, rec := recoverWith(t, f, list[0], func(c string) (auth.Proof, error) { return codes.Check(ctx, c) })

	// The attacker adds a passkey, an agent, and a session of their own.
	ev := auth.Event{Kind: auth.EventPasskeyAdded, At: f.clock.Now(), User: "alice"}
	if err = f.store.InsertCredential(ctx, auth.CredentialRecord{ID: []byte("attacker"), User: "alice", CreatedAt: f.clock.Now()}, false, ev); err != nil {
		t.Fatal(err)
	}
	agent := f.agent(t, rec, "repo")
	_, newer, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"repo"}, Proofs: []auth.Proof{passkeyProof("alice", f.clock.Now())}})
	if err != nil {
		t.Fatal(err)
	}
	list2, err := f.svc.RecoverySignIns(ctx, "alice")
	if err != nil || len(list2) != 1 || list2[0].Session != rec.Session {
		t.Fatalf("RecoverySignIns = %+v, %v; want the recovered session", list2, err)
	}

	if _, err = f.svc.UndoRecovery(ctx, rec, rec.Session); !errors.Is(err, auth.ErrStrongerFactorRequired) {
		t.Fatalf("undo from the recovered session: err = %v", err)
	}
	if _, err = f.svc.UndoRecovery(ctx, newer, rec.Session); !errors.Is(err, auth.ErrUndoNotAllowed) {
		t.Fatalf("undo from a session started after the recovery: err = %v, want ErrUndoNotAllowed", err)
	}
	_, old, err := f.svc.StepUp(ctx, oldTok.Reveal(), passkeyProof("alice", f.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	res, err := f.svc.UndoRecovery(ctx, old, rec.Session)
	if err != nil {
		t.Fatal(err)
	}
	if res.Sessions < 2 || res.Agents != 1 || res.Passkeys != 1 {
		t.Fatalf("UndoRecovery = %+v, want 2+ sessions, 1 agent, and 1 passkey", res)
	}
	f.mustReject(t, recTok, auth.ReasonRevoked)
	if a, err := f.store.Agent(ctx, agent.ID); err != nil || a.DisabledAt.IsZero() {
		t.Fatalf("the attacker's agent: %+v, %v; want it disabled", a, err)
	}
	if n := f.codesLeft(t); n != 0 {
		t.Fatalf("recovery codes left after undo = %d, want 0", n)
	}
	if again, err := f.svc.RecoverySignIns(ctx, "alice"); err != nil || len(again) != 0 {
		t.Fatalf("RecoverySignIns after undo = %+v, %v; want none", again, err)
	}
	if _, err := f.svc.UndoRecovery(ctx, old, rec.Session); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("undoing twice: err = %v, want ErrNotFound", err)
	}
	// Undoing lifts the hold.
	if _, _, err := f.svc.CreatePAT(ctx, old, auth.PATSpec{Name: "ci", Scopes: []string{"repo"}}); err != nil {
		t.Fatalf("CreatePAT after undo: %v", err)
	}
	if undone := f.stored(t, auth.EventRecoveryUndone); len(undone) != 1 || undone[0].Session != rec.Session || undone[0].Detail == "" {
		t.Fatalf("recovery_undone events = %+v", undone)
	}
}

func TestUndoingOneRecoveryKeepsTheHoldOfAnother(t *testing.T) {
	t.Parallel()
	f, codes, list := recoveryFixture(t, false)
	ctx := t.Context()
	check := func(c string) (auth.Proof, error) { return codes.Check(ctx, c) }
	f.clock.Advance(time.Minute)
	// The attacker recovers, adds a passkey to that session, recovers
	// again, and undoes the second recovery from the first session.
	firstTok, _ := recoverWith(t, f, list[0], check)
	_, first, err := f.svc.StepUp(ctx, firstTok.Reveal(), passkeyProof("alice", f.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(time.Minute)
	_, second := recoverWith(t, f, list[1], check)
	if _, err = f.svc.UndoRecovery(ctx, first, second.Session); !errors.Is(err, auth.ErrUndoNotAllowed) {
		t.Fatalf("undo from a session that used a recovery code: err = %v, want ErrUndoNotAllowed", err)
	}
	_, _, err = f.svc.CreatePAT(ctx, first, auth.PATSpec{Name: "ci", Scopes: []string{"repo"}})
	if r := (*auth.Refusal)(nil); !errors.As(err, &r) || r.Code != auth.CodeRecoveryHold {
		t.Fatalf("CreatePAT while held: err = %v, want a recovery hold", err)
	}
}

func TestRecoverySignInsSeeEveryEventInTheWindow(t *testing.T) {
	t.Parallel()
	f, codes, list := recoveryFixture(t, false)
	ctx := t.Context()
	f.clock.Advance(time.Minute)
	_, rec := recoverWith(t, f, list[0], func(c string) (auth.Proof, error) { return codes.Check(ctx, c) })
	// More sign-ins than one page of events can't push the recovery out.
	for range 1100 {
		f.human(t, "alice")
	}
	got, err := f.svc.RecoverySignIns(ctx, "alice")
	if err != nil || len(got) != 1 || got[0].Session != rec.Session {
		t.Fatalf("RecoverySignIns after 1,100 sign-ins = %+v, %v", got, err)
	}
}

func TestUndoRecoveryRemovesPasswordAndAddressSetSince(t *testing.T) {
	t.Parallel()
	for _, swapAddress := range []bool{false, true} {
		f, codes, list := recoveryFixture(t, false)
		ctx := t.Context()
		// Before the recovery: an address and a password.
		kept := auth.EmailRecord{Key: "alice@example.com", Address: "alice@example.com", User: "alice", CreatedAt: f.clock.Now(), VerifiedAt: f.clock.Now()}
		if err := f.store.ClaimEmail(ctx, auth.EmailClaim{Record: kept, Hash: "h-old", At: f.clock.Now()}); err != nil {
			t.Fatal(err)
		}
		oldTok, _, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{passkeyProof("alice", f.clock.Now())}})
		if err != nil {
			t.Fatal(err)
		}
		f.clock.Advance(time.Minute)
		_, rec := recoverWith(t, f, list[0], func(c string) (auth.Proof, error) { return codes.Check(ctx, c) })
		// The attacker changes the password, and maybe the address.
		pw := auth.PasswordSet{User: "alice", Hash: "h-attacker", Want: 1, At: f.clock.Now()}
		if err = f.store.SetPassword(ctx, pw, auth.Event{Kind: auth.EventPasswordChanged, At: f.clock.Now(), User: "alice"}); err != nil {
			t.Fatal(err)
		}
		if swapAddress {
			swapped := auth.EmailRecord{Key: "mallory@example.com", Address: "mallory@example.com", User: "alice", CreatedAt: f.clock.Now(), VerifiedAt: f.clock.Now()}
			if err = f.store.ClaimEmail(ctx, auth.EmailClaim{Record: swapped, Replace: true}); err != nil {
				t.Fatal(err)
			}
		}
		_, old, err := f.svc.StepUp(ctx, oldTok.Reveal(), passkeyProof("alice", f.clock.Now()))
		if err != nil {
			t.Fatal(err)
		}
		res, err := f.svc.UndoRecovery(ctx, old, rec.Session)
		if err != nil || !res.Password || res.Email != swapAddress {
			t.Fatalf("swapped address %v: UndoRecovery = %+v, %v", swapAddress, res, err)
		}
		if _, err = f.store.Password(ctx, "alice"); !errors.Is(err, auth.ErrNotFound) {
			t.Fatalf("the attacker's password survived: %v", err)
		}
		got, err := f.store.EmailByUser(ctx, "alice")
		switch {
		case swapAddress && !errors.Is(err, auth.ErrNotFound):
			t.Fatalf("the attacker's address survived: %+v, %v", got, err)
		case !swapAddress && (err != nil || got.Key != kept.Key):
			t.Fatalf("the address from before the recovery: %+v, %v", got, err)
		}
		if removed := f.stored(t, auth.EventPasswordRemoved); len(removed) != 1 || removed[0].User != "alice" || removed[0].Session != old.Session {
			t.Fatalf("password_removed events = %+v", removed)
		}
	}
}
