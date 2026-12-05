package auth_test

import (
	"errors"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
)

func TestApprovalTTLIsConfigurableWithinLimits(t *testing.T) {
	t.Parallel()
	for _, bad := range []time.Duration{-time.Minute, time.Second, 30 * time.Second, auth.MaxApprovalTTL + time.Second} {
		f := newFixture(t)
		if _, _, _, err := approvalFixture(t, f, auth.Need{Human: true, ApprovalTTL: bad}, "repo"); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("an approval TTL of %v: err = %v, want ErrInvalidInput", bad, err)
		}
		if _, err := auth.New(memstore.New(), auth.WithNeeds(auth.Need{Action: "repo.delete", ApprovalTTL: bad})); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("a floor with an approval TTL of %v: err = %v, want ErrInvalidInput", bad, err)
		}
	}

	// The default is 5 minutes.
	f := newFixture(t)
	_, _, req, err := approvalFixture(t, f, testNeed, "repo")
	if err != nil || !req.ExpiresAt.Equal(f.clock.Now().Add(auth.ApprovalTTL)) {
		t.Fatalf("the default TTL: %v, %v", req.ExpiresAt, err)
	}

	// A day-long approval for a background agent: it waits for the person
	// a day, shows in their inbox, and then waits a day to be redeemed.
	f = newFixture(t)
	ctx := t.Context()
	long := auth.Need{Human: true, ApprovalTTL: auth.MaxApprovalTTL}
	human, agent, req, err := approvalFixture(t, f, long, "repo")
	if err != nil || !req.ExpiresAt.Equal(f.clock.Now().Add(auth.MaxApprovalTTL)) {
		t.Fatalf("a 24-hour TTL: %v, %v", req.ExpiresAt, err)
	}
	f.clock.Advance(23 * time.Hour)
	if inbox, ierr := f.svc.PendingApprovals(ctx, human); ierr != nil || len(inbox) != 1 || inbox[0].ID != req.ID {
		t.Fatalf("the inbox 23 hours later: %+v, %v", inbox, ierr)
	}
	if err = f.svc.Approve(ctx, human, req.ID, tap(f, req)); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(23 * time.Hour)
	if err = f.svc.RedeemApproval(ctx, agent, req.ID, req.Action, long); err != nil {
		t.Fatalf("redeeming 23 hours after the grant: %v", err)
	}

	// A floor from WithNeeds keeps the shorter TTL.
	f = newFixture(t, auth.WithNeeds(auth.Need{Action: "repo.delete", ApprovalTTL: time.Hour}))
	human, _, req, err = approvalFixture(t, f, auth.Need{Human: true, ApprovalTTL: 2 * time.Hour}, "repo")
	if err != nil || !req.ExpiresAt.Equal(f.clock.Now().Add(time.Hour)) {
		t.Fatalf("a 2-hour TTL under a 1-hour floor: %v, %v", req.ExpiresAt, err)
	}
	if _, err = f.svc.Approval(ctx, human, req.ID); err != nil {
		t.Fatalf("the approval within its TTL: %v", err)
	}
	f.clock.Advance(time.Hour)
	if _, err = f.svc.Approval(ctx, human, req.ID); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("the approval after its TTL: err = %v, want not found", err)
	}
}
