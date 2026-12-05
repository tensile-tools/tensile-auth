package passkey

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"

	auth "tensile.tools/auth"
)

// ActionFinishApproval is the limiter action for [Passkeys.FinishApproval].
const ActionFinishApproval = "passkey.finish_approval"

// bound reports whether a ceremony of kind is for a known, signed-in user:
// a step-up or an approval.
func bound(kind string) bool { return kind == kindStepUp || kind == kindApproval }

// BeginApproval starts a passkey assertion that approves a, an approval
// from auth.Service.Approval, for the human behind who. Its WebAuthn
// challenge is auth.ApprovalChallenge for a's ID and digest, so the
// signature covers the exact action. Show a.Action.Summary and the agent
// that asked next to the prompt.
func (p *Passkeys) BeginApproval(ctx context.Context, who auth.Principal, a auth.Approval) ([]byte, error) {
	if who.IsAgent() || who.User == "" || who.User != a.User || who.Session == "" {
		return nil, fmt.Errorf("%w: an approval needs a session of the approving human", auth.ErrInvalidInput)
	}
	creds, err := p.store.ListCredentials(ctx, who.User)
	if err != nil {
		return nil, fmt.Errorf("passkey: listing credentials: %w", err)
	}
	if len(creds) == 0 {
		return nil, auth.RejectFactor(auth.ReasonFactorUnknown)
	}
	handle, err := p.store.UserHandle(ctx, who.User, nil)
	if err != nil {
		return nil, fmt.Errorf("passkey: reading user handle: %w", err)
	}
	wu, err := newWebUser(handle, User{}, creds)
	if err != nil {
		return nil, err
	}
	opts := append(p.loginOptions(), webauthn.WithChallenge(auth.ApprovalChallenge(a.ID, a.Digest)))
	assertion, session, err := p.wa.BeginLogin(wu, opts...)
	if err != nil {
		return nil, fmt.Errorf("passkey: beginning approval: %w", err)
	}
	if err := p.putCeremony(ctx, kindApproval, who.User, string(who.Session), ceremonyData{Session: *session, Label: a.ID, Digest: a.Digest[:]}); err != nil {
		return nil, err
	}
	return marshal(assertion)
}

// FinishApproval completes an approval that [Passkeys.BeginApproval] began
// in who's session, and returns a passkey proof whose Receipt holds the
// assertion. Pass it to auth.Service.Approve. Any failure returns
// auth.ErrFactorRejected.
func (p *Passkeys) FinishApproval(ctx context.Context, who auth.Principal, response []byte) (auth.Proof, error) {
	if err := p.rt.Allow(ctx, ActionFinishApproval, who.User); err != nil {
		return auth.Proof{}, err
	}
	var (
		approval string
		digest   [32]byte
	)
	proof, err := p.finishLogin(ctx, response, func(challenge string) (auth.Ceremony, ceremonyData, error) {
		if who.Session == "" {
			return auth.Ceremony{}, ceremonyData{}, auth.RejectFactor(auth.ReasonCeremonyInvalid)
		}
		cer, data, err := p.consume(ctx, challenge, string(who.Session), kindApproval)
		if err == nil && cer.User != who.User {
			err = auth.RejectFactor(auth.ReasonCeremonyInvalid)
		}
		approval = data.Label
		copy(digest[:], data.Digest)
		return cer, data, err
	})
	if err == nil {
		proof.Receipt, err = receiptOf(response, approval, digest)
	}
	p.rt.Report(ctx, ActionFinishApproval, who.User, err)
	return proof, err
}

// receiptOf builds the receipt for approval from a verified response.
func receiptOf(response []byte, approval string, digest [32]byte) (*auth.Receipt, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return nil, auth.RejectFactor(auth.ReasonFactorInvalid)
	}
	return &auth.Receipt{
		Approval: approval, Digest: digest, Credential: parsed.RawID,
		AuthenticatorData: parsed.Raw.AssertionResponse.AuthenticatorData,
		ClientDataJSON:    parsed.Raw.AssertionResponse.ClientDataJSON,
		Signature:         parsed.Raw.AssertionResponse.Signature,
	}, nil
}

// flagsPresentVerified holds the user-present (UP, bit 0) and
// user-verified (UV, bit 2) flags of WebAuthn authenticator data.
const flagsPresentVerified = 0x01 | 0x04

// ErrReceiptInvalid means a receipt doesn't verify.
var ErrReceiptInvalid = errors.New("passkey: receipt doesn't verify")

// VerifyReceipt checks that r is a valid passkey assertion, by a
// credential of user that is still stored, over auth.ApprovalChallenge for
// r's approval and digest, from one of the configured origins, with user
// presence and user verification (the UP and UV flags). Use it to check
// the receipt in an approval_granted event later. It returns [ErrReceiptInvalid] for any mismatch, including any
// change to the action, since the digest is part of the challenge.
func (p *Passkeys) VerifyReceipt(ctx context.Context, user auth.UserID, r auth.Receipt) error {
	rec, err := p.store.CredentialByID(ctx, r.Credential)
	if err != nil || rec.User != user {
		return ErrReceiptInvalid
	}
	var cred webauthn.Credential
	if err = json.Unmarshal(rec.Data, &cred); err != nil {
		return fmt.Errorf("passkey: decoding credential: %w", err)
	}
	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err = json.Unmarshal(r.ClientDataJSON, &cd); err != nil {
		return ErrReceiptInvalid
	}
	want := base64.RawURLEncoding.EncodeToString(auth.ApprovalChallenge(r.Approval, r.Digest))
	rpHash := sha256.Sum256([]byte(p.cfg.RPID))
	switch {
	case cd.Type != "webauthn.get" || cd.Challenge != want || !slices.Contains(p.cfg.Origins, cd.Origin):
		return ErrReceiptInvalid
	case len(r.AuthenticatorData) < 37 || !bytes.Equal(r.AuthenticatorData[:32], rpHash[:]):
		return ErrReceiptInvalid
	case r.AuthenticatorData[32]&flagsPresentVerified != flagsPresentVerified:
		return ErrReceiptInvalid
	}
	key, err := webauthncose.ParsePublicKey(cred.PublicKey)
	if err != nil {
		return ErrReceiptInvalid
	}
	clientHash := sha256.Sum256(r.ClientDataJSON)
	ok, err := webauthncose.VerifySignature(key, append(bytes.Clone(r.AuthenticatorData), clientHash[:]...), r.Signature)
	if err != nil || !ok {
		return ErrReceiptInvalid
	}
	return nil
}

// Accepted is what the browser client's Signal API sync needs: the user
// handle the passkeys were registered under, and the IDs of the passkeys
// that still exist, both base64url without padding.
type Accepted struct {
	UserID        string   `json:"userId"`
	CredentialIDs []string `json:"credentialIds"`
}

// AcceptedCredentials returns the passkeys that still exist for the human
// behind who, for a route the browser client's syncPasskeys reads. Add the
// person's current name and display name to the response when the app has
// them, so password managers show them too.
func (p *Passkeys) AcceptedCredentials(ctx context.Context, who auth.Principal) (Accepted, error) {
	if who.IsAgent() || who.User == "" {
		return Accepted{}, fmt.Errorf("%w: needs a human session", auth.ErrInvalidInput)
	}
	creds, err := p.store.ListCredentials(ctx, who.User)
	if err != nil {
		return Accepted{}, fmt.Errorf("passkey: listing credentials: %w", err)
	}
	out := Accepted{CredentialIDs: make([]string, 0, len(creds))}
	if len(creds) == 0 {
		return out, nil
	}
	handle, err := p.store.UserHandle(ctx, who.User, nil)
	if err != nil {
		return Accepted{}, fmt.Errorf("passkey: reading user handle: %w", err)
	}
	out.UserID = base64.RawURLEncoding.EncodeToString(handle)
	for i := range creds {
		out.CredentialIDs = append(out.CredentialIDs, base64.RawURLEncoding.EncodeToString(creds[i].ID))
	}
	return out, nil
}
