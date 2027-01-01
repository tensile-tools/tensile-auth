package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// Action describes one exact operation an agent asks its human to approve,
// for [Service.RequestApproval]. The approval is bound to the action's
// [Action.Digest], so it can't be redeemed for anything else.
type Action struct {
	// Kind names the operation, for example "repo.delete".
	Kind string `json:"kind"`
	// Resource names what it acts on, for example "acme/api".
	Resource string `json:"resource,omitempty"`
	// Params holds the parameters that matter, for example the branch.
	Params map[string]string `json:"params,omitempty"`
	// Summary is what the person reads before approving, for example
	// "Delete the repository acme/api". It is part of the digest, so the
	// text the person approved is the text that was signed.
	Summary string `json:"summary"`
}

// Digest returns the SHA-256 of the action's canonical JSON: its fields
// in a fixed order and its Params sorted by key. It identifies the action
// only when every string is UTF-8, which [Service.RequestApproval] and
// [Service.RedeemApproval] check.
func (a Action) Digest() [32]byte {
	b, err := json.Marshal(a)
	if err != nil {
		// A struct of strings and a string map always encodes.
		panic(err)
	}
	return sha256.Sum256(b)
}

func (a Action) validate() error {
	switch {
	case a.Kind == "" || len(a.Kind) > maxScopeLen:
		return fmt.Errorf("%w: an action needs a Kind of 1 to %d bytes", ErrInvalidInput, maxScopeLen)
	case a.Summary == "" || len(a.Summary) > 512 || !utf8.ValidString(a.Summary):
		return fmt.Errorf("%w: an action needs a Summary of 1 to 512 bytes of UTF-8", ErrInvalidInput)
	case len(a.Params) > 32:
		return fmt.Errorf("%w: an action has at most 32 params", ErrInvalidInput)
	case !a.validUTF8():
		return fmt.Errorf("%w: an action's Kind, Resource, and Params must be UTF-8; encode raw bytes first, for example with url.PathEscape", ErrInvalidInput)
	}
	return nil
}

// validUTF8 reports whether every string in a is UTF-8. JSON replaces
// each invalid byte with U+FFFD, so without this check two actions that
// differ only in such bytes have the same [Action.Digest].
func (a Action) validUTF8() bool {
	for k, v := range a.Params {
		if !utf8.ValidString(k) || !utf8.ValidString(v) {
			return false
		}
	}
	return utf8.ValidString(a.Kind) && utf8.ValidString(a.Resource) && utf8.ValidString(a.Summary)
}

// ApprovalState says where an approval is.
type ApprovalState string

// Approval states.
const (
	ApprovalPending  ApprovalState = "pending"
	ApprovalApproved ApprovalState = "approved"
	ApprovalDenied   ApprovalState = "denied"
)

// ApprovalTTL is how long an approval request waits for its human, and
// how long an approval waits to be redeemed, unless [Need.ApprovalTTL]
// sets another time.
const ApprovalTTL = 5 * time.Minute

// Limits of [Need.ApprovalTTL].
const (
	MinApprovalTTL = time.Minute
	MaxApprovalTTL = 24 * time.Hour
)

// validApprovalTTL checks a [Need.ApprovalTTL].
func validApprovalTTL(d time.Duration) error {
	if d != 0 && (d < MinApprovalTTL || d > MaxApprovalTTL) {
		return fmt.Errorf("%w: an approval TTL must be 0 or %v to %v, not %v", ErrInvalidInput, MinApprovalTTL, MaxApprovalTTL, d)
	}
	return nil
}

// approvalTTL returns how long an approval for n lives in each state.
func approvalTTL(n Need) time.Duration {
	if n.ApprovalTTL > 0 {
		return n.ApprovalTTL
	}
	return ApprovalTTL
}

// Approval is a request from an agent for its human to approve one
// action.
type Approval struct {
	// ID identifies the approval, for example "apr_…". It isn't a secret:
	// only the agent that asked can redeem it, and only for its action.
	ID string
	// User is the human who must approve.
	User UserID
	// Agent and Session are the agent session that asked.
	Agent   AgentID
	Session SessionID
	// Action is what the agent wants to do, and Digest its digest.
	Action Action
	Digest [32]byte
	// State is pending, approved, or denied.
	State ApprovalState
	// ExpiresAt is when the request, or the approval, expires.
	ExpiresAt time.Time
	// Need is what the action requires of a person; the approving human
	// must meet it, with the passkey tap counting as a fresh multi-factor
	// proof.
	Need Need
	// URL is the absolute address of the page where the person reviews
	// the approval, from [WithApprovalURL], or empty without it.
	URL string
}

// Receipt is the proof that a person approved one exact action: a passkey
// assertion over [ApprovalChallenge]. The audit log keeps it in the
// approval_granted event, and passkey.Passkeys.VerifyReceipt checks it
// against the credential's stored public key.
type Receipt struct {
	Approval          string   `json:"approval"`
	Digest            [32]byte `json:"digest"`
	Credential        []byte   `json:"credential"`
	AuthenticatorData []byte   `json:"authenticator_data"`
	ClientDataJSON    []byte   `json:"client_data_json"`
	Signature         []byte   `json:"signature"`
}

// ApprovalChallenge is the WebAuthn challenge for approving approval id
// with digest. A passkey that signs it signs the action itself.
func ApprovalChallenge(id string, digest [32]byte) []byte {
	h := sha256.New()
	h.Write([]byte("tensile approval\x00" + id + "\x00"))
	h.Write(digest[:])
	return h.Sum(nil)
}

// Audit event kinds for approvals. Every one carries the agent, its
// session, the approval's ID as Factor, and the action's summary as
// Detail.
const (
	EventApprovalRequested EventKind = "approval_requested"
	// EventApprovalGranted's Detail holds the [Receipt] as JSON.
	EventApprovalGranted  EventKind = "approval_granted"
	EventApprovalDenied   EventKind = "approval_denied"
	EventApprovalRedeemed EventKind = "approval_redeemed"
)

// Errors that approvals return.
var (
	// ErrApprovalPending means the human hasn't decided yet: retry later.
	ErrApprovalPending = NewError("auth: approval pending", Problem{
		Status: 409, Code: "approval_pending", Title: "Waiting for approval", RetryAfter: 5,
		Fix: "Wait for the person to approve, then try again. To wait in one request, retry with the header Prefer: wait=60.",
	})
	// ErrApprovalDenied means the human denied the request.
	ErrApprovalDenied = NewError("auth: approval denied", Problem{
		Status: 403, Code: "approval_denied", Title: "Request denied",
		Fix: "The person denied this request. Ask them before trying again.",
	})
	// ErrApprovalInvalid means the approval is unknown, expired, already
	// used, from another agent, or for a different action. It is spent
	// either way.
	ErrApprovalInvalid = NewError("auth: approval invalid", Problem{
		Status: 403, Code: "approval_invalid", Title: "That approval can't be used",
		Fix: "The approval expired, was used, or was for a different action. Ask again.",
	})
)

const (
	ceremonyApproval = "auth.approval"
	// ceremonyApprovalOpen maps an agent, a need's action, and an action's
	// digest to the approval that is open for them, so a repeated request
	// finds it instead of asking the person again.
	ceremonyApprovalOpen = "auth.approval.open"
	approvalPrefix       = "apr_"
)

// approvalOpenKey is the key of the record that names agent's open
// approval for an action with digest under a need with action needAction.
func approvalOpenKey(agent AgentID, needAction string, digest [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("approval open\x00" + string(agent) + "\x00" + needAction + "\x00"))
	h.Write(digest[:])
	return [32]byte(h.Sum(nil))
}

func approvalKey(state ApprovalState, id string) [32]byte {
	return sha256.Sum256([]byte("approval\x00" + string(state) + "\x00" + id))
}

type approvalData struct {
	Agent   AgentID   `json:"agent"`
	Session SessionID `json:"session"`
	Action  Action    `json:"action"`
	Need    needJSON  `json:"need"`
}

// needJSON is a [Need] as an approval stores it.
type needJSON struct {
	Action    string        `json:"action"`
	Assurance Assurance     `json:"assurance"`
	Within    time.Duration `json:"within,omitempty"`
	Human     bool          `json:"human,omitempty"`
	Scopes    []string      `json:"scopes,omitempty"`
	Hold      bool          `json:"hold,omitempty"`
	Purpose   Purpose       `json:"purpose,omitzero"`
	TTL       time.Duration `json:"ttl,omitempty"`
}

func toNeedJSON(n Need) needJSON {
	return needJSON{n.Action, n.Assurance, n.Within, n.Human, n.Scopes, n.HoldAfterRecovery, n.Purpose, n.ApprovalTTL}
}

func (n needJSON) need() Need {
	return Need{
		Action: n.Action, Assurance: n.Assurance, Within: n.Within, Human: n.Human, Scopes: n.Scopes,
		HoldAfterRecovery: n.Hold, Purpose: n.Purpose, ApprovalTTL: n.TTL,
	}
}

// RequestApproval records a request from agent for its human to approve
// act, for example after the agent got a human_required refusal. Show the
// person the approval with [Service.Approval], let them approve with a
// passkey through passkey.Passkeys.BeginApproval, and have the agent
// retry with [Service.RedeemApproval]. An unclaimed agent can't ask.
//
// need is what the action requires. The agent must meet every part of it
// that doesn't need a person (its scopes and the recovery hold), and the
// approving human must meet all of it.
//
// While the agent has a pending, unexpired approval for an action with the
// same digest under a need with the same action, RequestApproval returns
// that approval instead of a new one, and records nothing: an agent that
// asks again doesn't ask its person again.
func (s *Service) RequestApproval(ctx context.Context, agent Principal, act Action, need Need) (Approval, error) {
	a, _, err := s.requestApproval(ctx, agent, act, need)
	return a, err
}

// requestApproval is RequestApproval that also reports whether the
// approval is new.
func (s *Service) requestApproval(ctx context.Context, agent Principal, act Action, need Need) (Approval, bool, error) {
	if !agent.IsAgent() || agent.Unclaimed() || agent.Session == "" {
		return Approval{}, false, fmt.Errorf("%w: only a claimed agent's session can ask for approval", ErrInvalidInput)
	}
	if err := act.validate(); err != nil {
		return Approval{}, false, err
	}
	if need.Action == "" {
		need.Action = act.Kind
	}
	if err := need.validate(); err != nil {
		return Approval{}, false, err
	}
	need = s.need(need)
	if err := s.require(ctx, agent, AgentPart(need)); err != nil {
		return Approval{}, false, err
	}
	fs, ok := s.store.(FactorStore)
	if !ok {
		return Approval{}, false, fmt.Errorf("%w: approvals need a FactorStore", ErrInvalidInput)
	}
	digest := act.Digest()
	openKey := approvalOpenKey(agent.Agent, need.Action, digest)
	if a, found, err := s.openApproval(ctx, fs, agent, openKey, digest, need); err != nil || found {
		return a, false, err
	}
	var b [16]byte
	if _, err := io.ReadFull(s.rand, b[:]); err != nil {
		return Approval{}, false, fmt.Errorf("auth: generating an approval: %w", err)
	}
	now := s.now()
	a := Approval{
		ID: approvalPrefix + base64.RawURLEncoding.EncodeToString(b[:]), User: agent.User, Agent: agent.Agent,
		Session: agent.Session, Action: act, Digest: digest, State: ApprovalPending, ExpiresAt: now.Add(approvalTTL(need)),
		Need: need,
	}
	existing, found, err := s.claimOpenApproval(ctx, fs, agent, openKey, &a)
	if err != nil || found {
		return existing, false, err
	}
	if perr := s.putApproval(ctx, fs, &a); perr != nil {
		return Approval{}, false, perr
	}
	s.withURL(&a)
	rerr := s.recordApproval(ctx, EventApprovalRequested, &a, "")
	// The approval is stored even if the event wasn't, and a request
	// that asks again finds it without a notification, so notify now.
	s.notifyApproval(ctx, a)
	return a, true, rerr
}

// openApproval returns agent's pending approval that the record at
// openKey names, when it is for an action with digest under a need with
// need's action.
func (s *Service) openApproval(ctx context.Context, fs FactorStore, agent Principal, openKey, digest [32]byte, need Need) (Approval, bool, error) {
	now := s.now()
	rec, err := fs.CeremonyByID(ctx, openKey, now)
	switch {
	case errors.Is(err, ErrNotFound):
		return Approval{}, false, nil
	case err != nil:
		return Approval{}, false, fmt.Errorf("auth: reading an open approval: %w", err)
	case rec.Kind != ceremonyApprovalOpen || rec.User != agent.User || !strings.HasPrefix(rec.Binding, approvalPrefix):
		return Approval{}, false, nil
	}
	c, err := fs.CeremonyByID(ctx, approvalKey(ApprovalPending, rec.Binding), now)
	switch {
	case errors.Is(err, ErrNotFound):
		return Approval{}, false, nil
	case err != nil:
		return Approval{}, false, fmt.Errorf("auth: reading an approval: %w", err)
	}
	a, err := approvalFrom(&c, rec.Binding, ApprovalPending)
	if err != nil {
		return Approval{}, false, err
	}
	if a.Agent != agent.Agent || a.User != agent.User || a.Digest != digest || a.Need.Action != need.Action {
		return Approval{}, false, nil
	}
	s.withURL(&a)
	return a, true, nil
}

// claimOpenApproval records a as agent's open approval for its action. A
// concurrent request that claimed it first wins: its approval is returned
// with found true. A record whose approval was decided or expired is
// replaced. If the record can't be claimed in two tries, a is asked for
// without one, so a person may see the same request twice but an agent is
// never refused for it.
func (s *Service) claimOpenApproval(ctx context.Context, fs FactorStore, agent Principal, openKey [32]byte, a *Approval) (Approval, bool, error) {
	rec := Ceremony{ID: openKey, Kind: ceremonyApprovalOpen, User: a.User, Binding: a.ID, ExpiresAt: a.ExpiresAt}
	for range 2 {
		err := fs.PutCeremony(ctx, rec)
		if !errors.Is(err, ErrConflict) {
			if err != nil {
				return Approval{}, false, fmt.Errorf("auth: storing an open approval: %w", err)
			}
			return Approval{}, false, nil
		}
		if open, found, err := s.openApproval(ctx, fs, agent, openKey, a.Digest, a.Need); err != nil || found {
			return open, found, err
		}
		// The record names an approval that is no longer pending, or it
		// expired: remove it and try again.
		if _, err := fs.ConsumeCeremony(ctx, openKey, s.now(), ceremonyApprovalOpen); err != nil && !errors.Is(err, ErrNotFound) {
			return Approval{}, false, fmt.Errorf("auth: replacing an open approval: %w", err)
		}
	}
	return Approval{}, false, nil
}

// withURL sets a.URL from [WithApprovalURL].
func (s *Service) withURL(a *Approval) {
	if s.approvalURL != "" {
		a.URL = s.approvalURL + a.ID
	}
}

func (s *Service) putApproval(ctx context.Context, fs FactorStore, a *Approval) error {
	data, err := json.Marshal(approvalData{Agent: a.Agent, Session: a.Session, Action: a.Action, Need: toNeedJSON(a.Need)})
	if err != nil {
		return fmt.Errorf("auth: encoding an approval: %w", err)
	}
	c := Ceremony{ID: approvalKey(a.State, a.ID), Kind: ceremonyApproval, User: a.User, Binding: a.ID, Data: data, ExpiresAt: a.ExpiresAt}
	if err := fs.PutCeremony(ctx, c); err != nil {
		return fmt.Errorf("auth: storing an approval: %w", err)
	}
	return nil
}

// recordApproval records an approval event. The approval's state is
// already stored, so a failure here is returned for the caller to report,
// but the state change stands.
func (s *Service) recordApproval(ctx context.Context, kind EventKind, a *Approval, detail string) error {
	if detail == "" {
		detail = a.Action.Summary
	}
	ev := Event{
		Client: ClientFrom(ctx), Actor: ActorFrom(ctx), Kind: kind, At: s.now(),
		User: a.User, Agent: a.Agent, Session: a.Session, Factor: a.ID, Detail: detail,
	}
	if err := s.store.RecordEvent(ctx, ev); err != nil {
		return storeErr("record approval event", err)
	}
	s.emit(ctx, ev)
	return nil
}

func approvalFrom(c *Ceremony, id string, state ApprovalState) (Approval, error) {
	var d approvalData
	if err := json.Unmarshal(c.Data, &d); err != nil {
		return Approval{}, fmt.Errorf("auth: decoding an approval: %w", err)
	}
	return Approval{
		ID: id, User: c.User, Agent: d.Agent, Session: d.Session, Action: d.Action,
		Digest: d.Action.Digest(), State: state, ExpiresAt: c.ExpiresAt, Need: d.Need.need(),
	}, nil
}

// Approval returns approval id for its human to review: what the agent
// wants to do, and which agent and session asked. viewer must be a human
// session of the approval's user; anyone else gets [ErrNotFound].
func (s *Service) Approval(ctx context.Context, viewer Principal, id string) (Approval, error) {
	fs, ok := s.store.(FactorStore)
	if !ok || viewer.IsAgent() || viewer.Kind != SessionHuman || !strings.HasPrefix(id, approvalPrefix) {
		return Approval{}, ErrNotFound
	}
	now := s.now()
	for _, st := range []ApprovalState{ApprovalPending, ApprovalApproved, ApprovalDenied} {
		c, err := fs.CeremonyByID(ctx, approvalKey(st, id), now)
		switch {
		case errors.Is(err, ErrNotFound):
			continue
		case err != nil:
			return Approval{}, fmt.Errorf("auth: reading an approval: %w", err)
		case c.User != viewer.User:
			return Approval{}, ErrNotFound
		}
		a, err := approvalFrom(&c, id, st)
		s.withURL(&a)
		return a, err
	}
	return Approval{}, ErrNotFound
}

// maxPendingApprovals is the most approvals [Service.PendingApprovals]
// returns.
const maxPendingApprovals = 50

// PendingApprovals returns the approvals that wait for viewer's decision,
// newest first, at most 50: the person's inbox of agent requests. viewer
// must be a human session; any other principal gets none. Each approval
// is one that [Service.Approval] would show viewer, still pending and
// unexpired. It reads the approval_requested events of the last
// [MaxApprovalTTL].
func (s *Service) PendingApprovals(ctx context.Context, viewer Principal) ([]Approval, error) {
	out := []Approval{}
	if viewer.IsAgent() || viewer.Kind != SessionHuman || viewer.User == "" {
		return out, nil
	}
	since := s.now().Add(-MaxApprovalTTL)
	evs, err := s.Events(ctx, EventFilter{
		User: viewer.User, Kinds: []EventKind{EventApprovalRequested}, Descending: true, Limit: 4 * maxPendingApprovals,
	})
	if err != nil {
		return nil, err
	}
	for i := range evs {
		ev := &evs[i]
		if ev.At.Before(since) || len(out) == maxPendingApprovals {
			break
		}
		a, err := s.Approval(ctx, viewer, ev.Factor)
		switch {
		case errors.Is(err, ErrNotFound):
			continue
		case err != nil:
			return nil, err
		case a.State == ApprovalPending:
			out = append(out, a)
		}
	}
	return out, nil
}

// NeedApprove is the need [Service.Approve] and [Service.Deny] check.
var NeedApprove = Need{Action: "approval.decide", Assurance: AssuranceRecovering, Human: true}

// Approve approves approval id with proof, a passkey proof from
// passkey.Passkeys.FinishApproval whose assertion signed
// [ApprovalChallenge] for this approval. It records approval_granted with
// the [Receipt] in the audit log. human must be a session of the
// approval's user that meets [NeedApprove]. It returns [ErrNotFound] for
// an approval that isn't pending, and [ErrFactorRejected] for a proof that
// isn't bound to this approval.
func (s *Service) Approve(ctx context.Context, human Principal, id string, proof Proof) error {
	if err := s.Require(ctx, human, NeedApprove); err != nil {
		return err
	}
	a, err := s.Approval(ctx, human, id)
	switch {
	case err != nil:
		return err
	case a.State != ApprovalPending:
		return ErrNotFound
	case proof.User != human.User || proof.Method != MethodPasskey || proof.Receipt == nil ||
		proof.Receipt.Approval != id || proof.Receipt.Digest != a.Digest:
		return RejectFactor(ReasonFactorInvalid)
	}
	if _, _, err = checkProofs(human.User, []Proof{proof}, s.now()); err != nil {
		return err
	}
	if rerr := s.Require(ctx, approverView(human, proof), approverNeed(a.Need)); rerr != nil {
		return rerr
	}
	if derr := s.decide(ctx, &a, ApprovalApproved); derr != nil {
		return derr
	}
	// Wake the agent's wait once the grant is recorded, so the audit log
	// shows the grant before the redeem.
	defer s.waits.signal(id)
	receipt, err := json.Marshal(proof.Receipt)
	if err != nil {
		return fmt.Errorf("auth: encoding a receipt: %w", err)
	}
	return s.recordApproval(WithActor(ctx, human), EventApprovalGranted, &a, string(receipt))
}

// Deny denies approval id. human must be a session of the approval's user
// that meets [NeedApprove]. The agent's next [Service.RedeemApproval]
// returns [ErrApprovalDenied].
func (s *Service) Deny(ctx context.Context, human Principal, id string) error {
	if err := s.Require(ctx, human, NeedApprove); err != nil {
		return err
	}
	a, err := s.Approval(ctx, human, id)
	switch {
	case err != nil:
		return err
	case a.State != ApprovalPending:
		return ErrNotFound
	}
	if err := s.decide(ctx, &a, ApprovalDenied); err != nil {
		return err
	}
	defer s.waits.signal(id)
	return s.recordApproval(WithActor(ctx, human), EventApprovalDenied, &a, "")
}

// decide moves a pending approval to state. Consuming the pending record
// first means two decisions can't both win.
func (s *Service) decide(ctx context.Context, a *Approval, state ApprovalState) error {
	fs, ok := s.store.(FactorStore)
	if !ok {
		return ErrNotFound
	}
	now := s.now()
	if _, err := fs.ConsumeCeremony(ctx, approvalKey(ApprovalPending, a.ID), now, ceremonyApproval); err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrNotFound
		}
		return fmt.Errorf("auth: deciding an approval: %w", err)
	}
	a.State, a.ExpiresAt = state, now.Add(approvalTTL(a.Need))
	return s.putApproval(ctx, fs, a)
}

// RedeemApproval spends approval id for agent and act, so the agent can
// do act once. The approval must be approved, unexpired, unused, asked for
// by agent's agent, and for an action with the same digest. It returns
// [ErrApprovalPending] while the human hasn't decided, [ErrApprovalDenied]
// when they denied it, and [ErrApprovalInvalid] for anything else. A
// redeem by another agent, or for another action, leaves the approval in
// place, so nobody can burn an approval they don't own.
//
// need is the need of the operation the agent is about to do. It must have
// the same action, after [WithNeeds], as the need the approval was asked
// for, so an approval for one route's need can't open another route that
// describes the same action. The agent must still meet [AgentPart] of it.
func (s *Service) RedeemApproval(ctx context.Context, agent Principal, id string, act Action, need Need) error {
	fs, ok := s.store.(FactorStore)
	if !ok || !agent.IsAgent() || !strings.HasPrefix(id, approvalPrefix) {
		return ErrApprovalInvalid
	}
	now := s.now()
	key := approvalKey(ApprovalApproved, id)
	if need.Action == "" {
		need.Action = act.Kind
	}
	need = s.need(need)
	owned, err := s.ownsApproval(ctx, fs, agent, id, act, need)
	if err != nil {
		return err
	}
	if !owned {
		s.RecordAccessDenied(ctx, agent, "approval.redeem", ReasonApprovalMismatch)
		return ErrApprovalInvalid
	}
	if rerr := s.require(ctx, agent, AgentPart(need)); rerr != nil {
		return rerr
	}
	c, err := fs.ConsumeCeremony(ctx, key, now, ceremonyApproval)
	if errors.Is(err, ErrNotFound) {
		return unredeemable(ctx, fs, agent, id, now)
	}
	if err != nil {
		return fmt.Errorf("auth: redeeming an approval: %w", err)
	}
	a, err := approvalFrom(&c, id, ApprovalApproved)
	if err != nil {
		return err
	}
	if !a.covers(agent, act, need) {
		s.RecordAccessDenied(ctx, agent, "approval.redeem", ReasonApprovalMismatch)
		return ErrApprovalInvalid
	}
	return s.recordApproval(ctx, EventApprovalRedeemed, &a, "")
}

// covers reports whether a was asked for by agent, for act, under a need
// with the same action as need.
func (a *Approval) covers(agent Principal, act Action, need Need) bool {
	return act.validUTF8() && a.Agent == agent.Agent && a.User == agent.User && a.Digest == act.Digest() && a.Need.Action == need.Action
}

// unredeemable says why approval id isn't approved: it's pending, it was
// denied, or it's invalid.
func unredeemable(ctx context.Context, fs FactorStore, agent Principal, id string, now time.Time) error {
	if _, err := fs.CeremonyByID(ctx, approvalKey(ApprovalPending, id), now); err == nil {
		return ErrApprovalPending
	}
	if d, err := fs.CeremonyByID(ctx, approvalKey(ApprovalDenied, id), now); err == nil && d.User == agent.User {
		return ErrApprovalDenied
	}
	return ErrApprovalInvalid
}

// ownsApproval reports whether approval id, if it is approved, was asked
// for by agent, for act, under a need with the same action as need. It
// checks before spending, so another agent, or the right agent with
// another action or route, can't burn an approval it doesn't own. An
// approval that isn't approved passes, for RedeemApproval to report its
// state; a store error fails closed.
func (s *Service) ownsApproval(ctx context.Context, fs FactorStore, agent Principal, id string, act Action, need Need) (bool, error) {
	c, err := fs.CeremonyByID(ctx, approvalKey(ApprovalApproved, id), s.now())
	switch {
	case errors.Is(err, ErrNotFound):
		return true, nil
	case err != nil:
		return false, fmt.Errorf("auth: reading an approval: %w", err)
	}
	a, err := approvalFrom(&c, id, ApprovalApproved)
	if err != nil {
		return false, err
	}
	return a.covers(agent, act, need), nil
}

// AgentPart returns the parts of n an agent must meet itself before it can
// ask for an approval: its scopes and the recovery hold, without the
// parts only a person can meet. To check it, use
// [Service.RequireAgentPart], which applies [WithNeeds] before it strips
// these parts. [Service.Require] applies WithNeeds after, so it puts a
// Human floor back and refuses every agent.
func AgentPart(n Need) Need {
	n.Assurance, n.Within, n.Human, n.Purpose = AssuranceNone, 0, false, Purpose{}
	return n
}

// approverNeed is what the approving human must meet: the action's need,
// held after a recovery, and at least a single factor, never recovery
// mode. The passkey tap is bound to the action, so it stands in for a
// purpose elevation.
func approverNeed(n Need) Need {
	n.Human, n.HoldAfterRecovery, n.Purpose = true, true, Purpose{}
	n.Assurance = max(n.Assurance, AssuranceSingle)
	return n
}

// approverView is human with the approval's passkey proof applied: the
// tap is a fresh, multi-factor check.
func approverView(human Principal, proof Proof) Principal {
	human.Methods = mergeMethods(human.Methods, []Method{proof.Method})
	human.AuthenticatedAt = proof.At
	return human
}

// ReasonApprovalMismatch is recorded when an approval is redeemed by
// another agent or for another action.
const ReasonApprovalMismatch Reason = "approval_mismatch"

// WithApprovalURL sets the page where a person reviews an approval, as an
// absolute URL to which the approval's ID is appended: for example
// "https://app.example/approve/" gives "https://app.example/approve/apr_…".
// [Approval.URL] holds the result, and authhttp.Approvable puts it in the
// challenge an agent gets. It must use https, or http on a loopback host
// such as localhost, and have no fragment. The URL comes only from this
// setting, never from a request, so an agent can't point a person at
// another host.
func WithApprovalURL(base string) Option { return func(s *Service) { s.approvalURL = base } }

// ApprovalURL returns the approval page's URL from [WithApprovalURL], or
// "" without it. authhttp reads it to know which page is the approval
// page.
func (r Runtime) ApprovalURL() string { return r.s.approvalURL }

// validApprovalURL checks what WithApprovalURL set.
func validApprovalURL(base string) error {
	if base == "" {
		return nil
	}
	u, err := url.Parse(base)
	if err == nil && u.Host != "" && u.Fragment == "" && u.User == nil &&
		(u.Scheme == "https" || (u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
		return nil
	}
	return fmt.Errorf("%w: the approval URL must be an absolute https URL, or http on a loopback host, without a fragment: %q", ErrInvalidInput, base)
}

// isLoopbackHost reports whether host is localhost or a loopback address.
func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
