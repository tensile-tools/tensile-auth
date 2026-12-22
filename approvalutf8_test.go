package auth_test

import (
	"errors"
	"testing"

	auth "tensile.tools/auth"
)

// JSON replaces each invalid byte with U+FFFD, so an action that isn't
// UTF-8 shares its digest with others.
func TestApprovalRefusesActionsThatArentUTF8(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, human := f.human(t, "alice", "repo")
	a := f.agent(t, human, "repo")
	_, agent := f.delegate(t, human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"repo"}})
	for name, act := range map[string]auth.Action{
		"kind":        {Kind: "file.\xff", Summary: "Delete a file"},
		"resource":    {Kind: "file.delete", Resource: "/data/a\xff", Summary: "Delete a file"},
		"param key":   {Kind: "file.delete", Summary: "Delete a file", Params: map[string]string{"\xff": "x"}},
		"param value": {Kind: "file.delete", Summary: "Delete a file", Params: map[string]string{"ref": "x\xff"}},
	} {
		if _, err := f.svc.RequestApproval(ctx, agent, act, testNeed); !errors.Is(err, auth.ErrInvalidInput) {
			t.Errorf("%s: RequestApproval = %v, want ErrInvalidInput", name, err)
		}
	}

	// The replacement character itself is UTF-8, so a person can approve
	// it. The approval must not redeem for the raw byte it stands in for.
	shown := auth.Action{Kind: "file.delete", Resource: "/data/a\ufffd", Summary: "Delete a file"}
	runs := shown
	runs.Resource = "/data/a\xff"
	req, err := f.svc.RequestApproval(ctx, agent, shown, testNeed)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.svc.Approve(ctx, human, req.ID, tap(f, req)); err != nil {
		t.Fatal(err)
	}
	if err = f.svc.RedeemApproval(ctx, agent, req.ID, runs, testNeed); !errors.Is(err, auth.ErrApprovalInvalid) {
		t.Fatalf("redeeming for a raw byte = %v, want ErrApprovalInvalid", err)
	}
	if err = f.svc.RedeemApproval(ctx, agent, req.ID, shown, testNeed); err != nil {
		t.Fatalf("the approved action after a wrong redeem: %v", err)
	}
}
