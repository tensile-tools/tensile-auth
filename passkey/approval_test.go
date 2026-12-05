package passkey_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"

	auth "tensile.tools/auth"
	"tensile.tools/auth/passkey"
)

// testNeed is the need the approvals in these tests are asked for.
var testNeed = auth.Need{Human: true, Assurance: auth.AssuranceSingle}

func TestApprovalBindsOneTapToOneAction(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	ctx := t.Context()
	d := newDevice(true)
	h.register(t, "alice", d)
	_, human, err := h.svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := h.svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "Claude Code", Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	_, agent, err := h.svc.Delegate(ctx, human, auth.DelegateSpec{Agent: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	act := auth.Action{Kind: "repo.delete", Resource: "acme/api", Summary: "Delete the repository acme/api"}
	req, err := h.svc.RequestApproval(ctx, agent, act, testNeed)
	if err != nil {
		t.Fatal(err)
	}
	if err = h.svc.RedeemApproval(ctx, agent, req.ID, act, testNeed); !errors.Is(err, auth.ErrApprovalPending) {
		t.Fatalf("redeem while pending: err = %v, want ErrApprovalPending", err)
	}
	_, bob, err := h.svc.StartSession(ctx, "bob", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.svc.Approval(ctx, bob, req.ID); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("another user viewing the approval: err = %v, want ErrNotFound", err)
	}
	view, err := h.svc.Approval(ctx, human, req.ID)
	if err != nil || view.Action.Summary != act.Summary || view.Agent != a.ID || view.State != auth.ApprovalPending {
		t.Fatalf("Approval = %+v, %v", view, err)
	}

	opts, err := h.pk.BeginApproval(ctx, human, view)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := h.pk.FinishApproval(ctx, human, d.assert(t, rp, opts, 0))
	if err != nil || proof.Receipt == nil || proof.Receipt.Digest != act.Digest() {
		t.Fatalf("FinishApproval: %+v, %v", proof, err)
	}
	if err = h.svc.Approve(ctx, human, req.ID, proof); err != nil {
		t.Fatal(err)
	}
	if err = h.svc.Approve(ctx, human, req.ID, proof); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("approving twice: err = %v, want ErrNotFound", err)
	}

	// The receipt in the audit log verifies, and fails for any other action.
	evs, err := h.svc.Events(ctx, auth.EventFilter{Kinds: []auth.EventKind{auth.EventApprovalGranted}})
	if err != nil || len(evs) != 1 {
		t.Fatalf("approval_granted events = %d, %v", len(evs), err)
	}
	var receipt auth.Receipt
	if err = json.Unmarshal([]byte(evs[0].Detail), &receipt); err != nil {
		t.Fatal(err)
	}
	if err = h.pk.VerifyReceipt(ctx, "alice", receipt); err != nil {
		t.Fatalf("VerifyReceipt: %v", err)
	}
	forged := receipt
	forged.Digest = auth.Action{Kind: "repo.delete", Resource: "acme/web", Summary: "Delete the repository acme/web"}.Digest()
	if err = h.pk.VerifyReceipt(ctx, "alice", forged); !errors.Is(err, passkey.ErrReceiptInvalid) {
		t.Fatalf("a receipt for another action: err = %v, want ErrReceiptInvalid", err)
	}

	// Only the asking agent, only for the same action, only once; a wrong
	// redeem leaves the approval for the right one.
	other := act
	other.Resource = "acme/web"
	if err = h.svc.RedeemApproval(ctx, agent, req.ID, other, testNeed); !errors.Is(err, auth.ErrApprovalInvalid) {
		t.Fatalf("redeem for another action: err = %v, want ErrApprovalInvalid", err)
	}
	if err = h.svc.RedeemApproval(ctx, agent, req.ID, act, testNeed); err != nil {
		t.Fatalf("redeem after a wrong redeem: %v", err)
	}
	if err = h.svc.RedeemApproval(ctx, agent, req.ID, act, testNeed); !errors.Is(err, auth.ErrApprovalInvalid) {
		t.Fatalf("redeem twice: err = %v, want ErrApprovalInvalid", err)
	}
	req2, err := h.svc.RequestApproval(ctx, agent, act, testNeed)
	if err != nil {
		t.Fatal(err)
	}
	view2, err := h.svc.Approval(ctx, human, req2.ID)
	if err != nil {
		t.Fatal(err)
	}
	opts, err = h.pk.BeginApproval(ctx, human, view2)
	if err != nil {
		t.Fatal(err)
	}
	proof2, err := h.pk.FinishApproval(ctx, human, d.assert(t, rp, opts, 1))
	if err != nil {
		t.Fatal(err)
	}
	if err = h.svc.Approve(ctx, human, req.ID, proof2); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("a proof for one approval used on another: err = %v", err)
	}
	if err = h.svc.Approve(ctx, human, req2.ID, proof2); err != nil {
		t.Fatal(err)
	}
	if err = h.svc.RedeemApproval(ctx, agent, req2.ID, act, testNeed); err != nil {
		t.Fatalf("redeem: %v", err)
	}
	if err = h.svc.RedeemApproval(ctx, agent, req2.ID, act, testNeed); !errors.Is(err, auth.ErrApprovalInvalid) {
		t.Fatalf("redeem twice: err = %v, want ErrApprovalInvalid", err)
	}
}

func TestDeniedApprovalTellsTheAgent(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	ctx := t.Context()
	_, human, err := h.svc.StartSession(ctx, "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := h.svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "bot"})
	if err != nil {
		t.Fatal(err)
	}
	_, agent, err := h.svc.Delegate(ctx, human, auth.DelegateSpec{Agent: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	act := auth.Action{Kind: "secrets.read", Summary: "Read production secrets"}
	req, err := h.svc.RequestApproval(ctx, agent, act, testNeed)
	if err != nil {
		t.Fatal(err)
	}
	if err = h.svc.Deny(ctx, human, req.ID); err != nil {
		t.Fatal(err)
	}
	if err = h.svc.RedeemApproval(ctx, agent, req.ID, act, testNeed); !errors.Is(err, auth.ErrApprovalDenied) {
		t.Fatalf("redeem after a denial: err = %v, want ErrApprovalDenied", err)
	}
	if p := auth.Describe(auth.ErrApprovalDenied); p.Code != "approval_denied" || p.Status != 403 {
		t.Fatalf("Describe(ErrApprovalDenied) = %+v", p)
	}
	if _, err = h.svc.RequestApproval(ctx, human, act, auth.Need{Human: true}); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("a human asking for approval: err = %v", err)
	}
}

func TestAcceptedCredentialsListsWhatStillExists(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	h.register(t, "alice", newDevice(true))
	_, p, err := h.svc.StartSession(t.Context(), "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.pk.AcceptedCredentials(t.Context(), p)
	if err != nil || got.UserID == "" || len(got.CredentialIDs) != 1 {
		t.Fatalf("AcceptedCredentials = %+v, %v", got, err)
	}
}

// TestReceiptNeedsUserPresence checks that an approval receipt whose
// authenticator data lacks the user-present (UP) flag doesn't verify, even
// with user verification and a valid signature over the right challenge.
func TestReceiptNeedsUserPresence(t *testing.T) {
	t.Parallel()
	h := newHarness(t, passkey.Config{})
	ctx := t.Context()
	d := newDevice(true)
	h.register(t, "alice", d)
	_, human, err := h.svc.StartSession(ctx, "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := h.svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "bot"})
	if err != nil {
		t.Fatal(err)
	}
	_, agent, err := h.svc.Delegate(ctx, human, auth.DelegateSpec{Agent: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	act := auth.Action{Kind: "repo.delete", Resource: "acme/api", Summary: "Delete the repository acme/api"}
	req, err := h.svc.RequestApproval(ctx, agent, act, testNeed)
	if err != nil {
		t.Fatal(err)
	}
	view, err := h.svc.Approval(ctx, human, req.ID)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := h.pk.BeginApproval(ctx, human, view)
	if err != nil {
		t.Fatal(err)
	}
	d.a.Options.UserNotPresent = true
	response := d.assert(t, rp, opts, 0)
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Response.AuthenticatorData.Flags.HasUserPresent() || !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		t.Fatalf("flags = %08b, want UV without UP", parsed.Response.AuthenticatorData.Flags)
	}
	receipt := auth.Receipt{
		Approval: view.ID, Digest: view.Digest, Credential: parsed.RawID,
		AuthenticatorData: parsed.Raw.AssertionResponse.AuthenticatorData,
		ClientDataJSON:    parsed.Raw.AssertionResponse.ClientDataJSON,
		Signature:         parsed.Raw.AssertionResponse.Signature,
	}
	if err = h.pk.VerifyReceipt(ctx, "alice", receipt); !errors.Is(err, passkey.ErrReceiptInvalid) {
		t.Fatalf("VerifyReceipt without UP: err = %v, want ErrReceiptInvalid", err)
	}
	if _, err = h.pk.FinishApproval(ctx, human, response); !errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("FinishApproval without UP: err = %v, want ErrFactorRejected", err)
	}
}
