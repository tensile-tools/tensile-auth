package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	zcrypto "github.com/zitadel/oidc/v3/pkg/crypto"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	auth "tensile.tools/auth"
	"tensile.tools/auth/internal/token"
)

// userCodeAlphabet is the alphabet RFC 8628 suggests for user codes: 20
// consonants, so codes can't spell words. 8 characters carry about 34.6
// bits, enough because entering codes is rate-limited and a code lives
// only 15 minutes.
const (
	userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
	userCodeLen      = 8
)

// newUserCode returns a random user code, without the dash it is shown
// with.
func newUserCode(r io.Reader) (string, error) {
	const reject = 240 // the largest multiple of 20 that fits in a byte
	out := make([]byte, 0, userCodeLen)
	var buf [16]byte
	for len(out) < userCodeLen {
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b < reject && len(out) < userCodeLen {
				out = append(out, userCodeAlphabet[int(b)%len(userCodeAlphabet)])
			}
		}
	}
	return string(out), nil
}

// normalizeUserCode upper-cases a user code and drops dashes and spaces.
// It reports whether the result can be a user code at all.
func normalizeUserCode(s string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		switch {
		case r == '-' || r == ' ':
		case strings.ContainsRune(userCodeAlphabet, r):
			b.WriteRune(r)
		default:
			return "", false
		}
	}
	return b.String(), b.Len() == userCodeLen
}

func userCodeHash(code string) [32]byte { return sha256.Sum256([]byte("tensile-user-code:" + code)) }

// FormatUserCode returns a user code as users see it, XXXX-XXXX.
func FormatUserCode(code string) string {
	if len(code) != userCodeLen {
		return code
	}
	return code[:4] + "-" + code[4:]
}

// deviceResponse is an RFC 8628 device authorization response.
type deviceResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// DeviceAuthorization starts the device flow (RFC 8628, section 3.1).
func (s *server) DeviceAuthorization(ctx context.Context, cr *op.ClientRequest[oidc.DeviceAuthorizationRequest]) (*op.Response, error) {
	p := s.p
	c, err := clientOf(cr.Client)
	if err != nil {
		return nil, err
	}
	if !c.allows(GrantDeviceCode) {
		return nil, oidc.ErrUnauthorizedClient().WithDescription("the client may not use the device flow")
	}
	if len(cr.Form["resource"]) > 0 {
		return nil, oidc.ErrInvalidTarget().WithDescription("the device flow doesn't issue tokens for a resource")
	}
	now := p.rt.Now()
	device, err := token.Generate(rand.Reader, p.rt.Brand(), token.KindDeviceCode)
	if err != nil {
		return nil, p.serverError(ctx, "generating a device code", err)
	}
	var user string
	// A user code that collides with a pending one fails the insert; a
	// second collision in a row means something else is wrong.
	for range 3 {
		if user, err = newUserCode(rand.Reader); err != nil {
			return nil, p.serverError(ctx, "generating a user code", err)
		}
		err = p.devices.InsertDeviceCode(ctx, auth.DeviceCode{
			DeviceHash: token.Hash(device), UserHash: userCodeHash(user), Client: c.ID,
			Scopes: c.narrow(cr.Data.Scopes), Requester: auth.ClientFrom(ctx), CreatedAt: now,
			ExpiresAt: now.Add(DeviceCodeTTL), Interval: DeviceInterval, State: auth.DevicePending,
		})
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, p.serverError(ctx, "storing a device code", err)
	}
	p.rt.Report(ctx, ActionDeviceCode, "", nil)
	verify := p.url(p.cfg.DevicePage)
	return noStore(deviceResponse{
		DeviceCode: device, UserCode: FormatUserCode(user), VerificationURI: verify,
		VerificationURIComplete: verify + "?user_code=" + url.QueryEscape(FormatUserCode(user)),
		ExpiresIn:               int(DeviceCodeTTL / time.Second), Interval: int(DeviceInterval / time.Second),
	}), nil
}

// pollTolerance forgives a device that polls slightly early, because
// clocks and networks jitter and the gh CLI gives up after two slow_down
// responses.
const pollTolerance = time.Second

// DeviceToken answers a device's poll (RFC 8628, section 3.4).
func (s *server) DeviceToken(ctx context.Context, cr *op.ClientRequest[oidc.DeviceAccessTokenRequest]) (*op.Response, error) {
	p := s.p
	c, err := clientOf(cr.Client)
	if err != nil {
		return nil, err
	}
	if !p.parseCode(cr.Data.DeviceCode, token.KindDeviceCode) {
		return nil, p.reject(ctx, ActionToken, auth.ReasonFactorUnknown, errInvalidGrant())
	}
	now := p.rt.Now()
	d, err := p.devices.PollDeviceCode(ctx, token.Hash(cr.Data.DeviceCode), now)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return nil, oidc.ErrExpiredDeviceCode()
	case err != nil:
		return nil, p.serverError(ctx, "polling a device code", err)
	case d.Client != c.ID:
		return nil, p.reject(ctx, ActionToken, auth.ReasonClientMismatch, errInvalidGrant())
	}
	switch d.State {
	case auth.DevicePending:
		if !d.LastPolledAt.IsZero() && now.Sub(d.LastPolledAt) < d.Interval-pollTolerance {
			return nil, oidc.ErrSlowDown()
		}
		return nil, oidc.ErrAuthorizationPending()
	case auth.DeviceDenied:
		return nil, oidc.ErrAccessDenied()
	case auth.DeviceApproved:
	default:
		return nil, p.serverError(ctx, "polling a device code", fmt.Errorf("unknown state %d", d.State))
	}
	owner := auth.Principal{
		Kind: auth.SessionHuman, User: d.User, Session: d.Session, Scopes: d.Granted,
		AuthenticatedAt: d.AuthenticatedAt, Methods: d.Methods,
	}
	resp, err := p.issue(ctx, c, owner, d.Granted, "", "")
	if err != nil {
		return nil, err
	}
	return noStore(resp), nil
}

// DeviceRequest describes a pending device request, for the device page.
type DeviceRequest struct {
	// Client and ClientName identify the application asking.
	Client     string
	ClientName string
	// Scopes the application asks for. Approval grants those that the
	// approving session holds, and every OpenID Connect scope.
	Scopes []string
	// Requester is the client key of the device that asked, such as its IP
	// address, when the application sets one with auth.WithClient. Show it,
	// so users notice a request they didn't start.
	Requester string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// DeviceRequest returns the pending device request for a user code, as the
// user typed it. who is the signed-in user, for the limiter. Every failure
// returns an error matching auth.ErrFactorRejected, or auth.ErrThrottled.
func (p *Provider) DeviceRequest(ctx context.Context, who auth.Principal, userCode string) (DeviceRequest, error) {
	d, err := p.lookupUserCode(ctx, who, userCode)
	p.rt.Report(ctx, ActionDeviceVerify, who.User, err)
	if err != nil {
		return DeviceRequest{}, err
	}
	name := d.Client
	if c := p.clients[d.Client]; c != nil {
		name = c.Name
	}
	return DeviceRequest{
		Client: d.Client, ClientName: name, Scopes: slices.Clone(d.Scopes), Requester: d.Requester,
		CreatedAt: d.CreatedAt, ExpiresAt: d.ExpiresAt,
	}, nil
}

// ApproveDevice approves the device request for a user code on behalf of
// the human behind who, which must be a human session that authenticated
// within [ApproveFreshFor]; otherwise it returns auth.ErrStepUpRequired.
// The device's next poll receives tokens for the requested scopes that who
// holds. Every failure of the code returns an error matching
// auth.ErrFactorRejected.
func (p *Provider) ApproveDevice(ctx context.Context, who auth.Principal, userCode string) error {
	return p.decideDevice(ctx, who, userCode, auth.DeviceApproved)
}

// DenyDevice refuses the device request for a user code. The device's
// next poll receives access_denied.
func (p *Provider) DenyDevice(ctx context.Context, who auth.Principal, userCode string) error {
	return p.decideDevice(ctx, who, userCode, auth.DeviceDenied)
}

func (p *Provider) decideDevice(ctx context.Context, who auth.Principal, userCode string, state auth.DeviceState) error {
	if who.Kind != auth.SessionHuman || who.Session == "" {
		return fmt.Errorf("%w: only a human session can decide a device request", auth.ErrInvalidInput)
	}
	now := p.rt.Now()
	if state == auth.DeviceApproved {
		if err := p.svc.Require(ctx, who, NeedApprove); err != nil {
			return err
		}
	}
	err := p.decide(ctx, who, userCode, state, now)
	p.rt.Report(ctx, ActionDeviceVerify, who.User, err)
	return err
}

func (p *Provider) decide(ctx context.Context, who auth.Principal, userCode string, state auth.DeviceState, now time.Time) error {
	d, err := p.lookupUserCode(ctx, who, userCode)
	if err != nil {
		return err
	}
	kind := auth.EventDeviceApproved
	if state == auth.DeviceDenied {
		kind = auth.EventDeviceDenied
	}
	ev := auth.Event{
		Kind: kind, At: now, User: who.User, Session: who.Session, Factor: d.Client, Client: auth.ClientFrom(ctx),
	}
	err = p.devices.DecideDeviceCode(ctx, d.UserHash, auth.DeviceDecision{
		State: state, At: now, User: who.User, Session: who.Session, Granted: grantable(d.Scopes, who),
		AuthenticatedAt: who.AuthenticatedAt, Methods: who.Methods,
	}, ev)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return auth.RejectFactor(auth.ReasonFactorUnknown)
	case errors.Is(err, auth.ErrConflict):
		return auth.RejectFactor(auth.ReasonCodeReused)
	case err != nil:
		return fmt.Errorf("oauth: deciding a device request: %w", err)
	}
	p.rt.Observe(ctx, ev)
	return nil
}

// lookupUserCode finds the pending device code for a user code, after
// asking the limiter.
func (p *Provider) lookupUserCode(ctx context.Context, who auth.Principal, userCode string) (auth.DeviceCode, error) {
	if err := p.rt.Allow(ctx, ActionDeviceVerify, who.User); err != nil {
		return auth.DeviceCode{}, err
	}
	code, ok := normalizeUserCode(userCode)
	if !ok {
		return auth.DeviceCode{}, auth.RejectFactor(auth.ReasonFactorInvalid)
	}
	d, err := p.devices.DeviceByUserCode(ctx, userCodeHash(code), p.rt.Now())
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return auth.DeviceCode{}, auth.RejectFactor(auth.ReasonFactorUnknown)
	case err != nil:
		return auth.DeviceCode{}, fmt.Errorf("oauth: reading a device code: %w", err)
	case d.State != auth.DevicePending:
		return auth.DeviceCode{}, auth.RejectFactor(auth.ReasonCodeReused)
	}
	return d, nil
}

func signJWT(claims map[string]any, signer jose.Signer) (string, error) {
	return zcrypto.Sign(claims, signer)
}
