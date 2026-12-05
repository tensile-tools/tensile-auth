package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"time"

	auth "tensile.tools/auth"
)

// PathRegister is the dynamic client registration endpoint (RFC 7591),
// served only when Config.Registration is set.
const PathRegister = "/login/oauth/register"

// ActionRegister limits dynamic client registrations.
const ActionRegister = "oauth.register"

// DefaultRegistrationTTL is how long a registered client lives when
// RegistrationConfig.TTL is zero.
const DefaultRegistrationTTL = 30 * 24 * time.Hour

// RegistrationConfig turns on dynamic client registration (RFC 7591),
// which the MCP specification deprecates in favor of client ID metadata
// documents, but which clients such as Grok Build (formerly Cursor) still use.
//
// Registration admits only public clients that state an application_type
// whose redirect URIs fit it: "native" with loopback http URIs, or "web"
// with https URIs. Each request passes the limiter as ActionRegister
// first. A registered client follows the rules of every dynamic client:
// it must name one of Config.Resources, gets only the code flow with PKCE
// and refresh tokens, and always sees the consent page. It expires after
// TTL, after which it must register again.
type RegistrationConfig struct {
	// TTL is how long a registered client lives. Zero means
	// DefaultRegistrationTTL.
	TTL time.Duration
}

// Registration limits.
const (
	maxRegistrationBody = 16 << 10
	registeredPrefix    = "dcr_"
	registeredIDLen     = 32
	ceremonyClient      = "oauth.client"
)

// registrationRequest is the subset of RFC 7591 client metadata a
// registration may carry.
type registrationRequest struct {
	RedirectURIs            []string        `json:"redirect_uris"`
	ClientName              *string         `json:"client_name"`
	ApplicationType         string          `json:"application_type"`
	TokenEndpointAuthMethod *string         `json:"token_endpoint_auth_method"`
	GrantTypes              []string        `json:"grant_types"`
	ResponseTypes           []string        `json:"response_types"`
	JWKS                    json.RawMessage `json:"jwks"`
	JWKSURI                 json.RawMessage `json:"jwks_uri"`
}

// registeredClient is a registered client as stored in its ceremony.
type registeredClient struct {
	Name            string      `json:"name"`
	RedirectURIs    []string    `json:"redirect_uris"`
	ApplicationType string      `json:"application_type"`
	Grants          []GrantType `json:"grants"`
	IssuedAt        time.Time   `json:"issued_at"`
}

// registrationResponse is the RFC 7591 response.
type registrationResponse struct {
	ClientID                string   `json:"client_id"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	ApplicationType         string   `json:"application_type"`
}

func registeredKey(id string) [32]byte {
	return sha256.Sum256([]byte("tensile-registered-client:" + id))
}

// registrationOn reports whether dynamic client registration is on.
func (p *Provider) registrationOn() bool { return p.cfg.Registration != nil }

// registrationTTL returns how long a registered client lives.
func (p *Provider) registrationTTL() time.Duration {
	if p.cfg.Registration == nil || p.cfg.Registration.TTL <= 0 {
		return DefaultRegistrationTTL
	}
	return p.cfg.Registration.TTL
}

// registeredClientByID returns a registered client, or errUnknownClient
// when registration is off or the client doesn't exist or has expired.
func (p *Provider) registeredClientByID(ctx context.Context, id string) (*client, error) {
	if !p.registrationOn() || !strings.HasPrefix(id, registeredPrefix) {
		return nil, errUnknownClient
	}
	c, err := p.factors.CeremonyByID(ctx, registeredKey(id), p.rt.Now())
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return nil, errUnknownClient
	case err != nil:
		return nil, fmt.Errorf("%w: %w", errClientUnavailable, err)
	case c.Kind != ceremonyClient:
		return nil, errUnknownClient
	}
	var rc registeredClient
	if err := json.Unmarshal(c.Data, &rc); err != nil {
		return nil, fmt.Errorf("%w: decoding a registered client: %w", errClientUnavailable, err)
	}
	return &client{
		Client: Client{
			ID: id, Name: rc.Name, RedirectURIs: rc.RedirectURIs, Native: rc.ApplicationType == "native",
			Grants: rc.Grants, Refresh: slices.Contains(rc.Grants, GrantRefreshToken),
		},
		kind: ClientRegistered,
	}, nil
}

// registrationError writes an RFC 7591 error response.
func registrationError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	//nolint:errcheck // the client left
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": description})
}

// serveRegister handles a registration request.
func (p *Provider) serveRegister(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		registrationError(w, http.StatusMethodNotAllowed, "invalid_request", "use POST")
		return
	}
	// The limiter runs before any other work.
	if err := p.rt.Allow(ctx, ActionRegister, ""); err != nil {
		if errors.Is(err, auth.ErrThrottled) {
			registrationError(w, http.StatusTooManyRequests, "invalid_request", "too many registrations; retry later")
			return
		}
		p.rt.Logger().LogAttrs(ctx, slog.LevelError, "oauth registration limiter failed", slog.String("error", err.Error()))
		registrationError(w, http.StatusServiceUnavailable, "server_error", "the server is temporarily unavailable")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRegistrationBody+1))
	if err != nil || len(body) > maxRegistrationBody {
		registrationError(w, http.StatusBadRequest, "invalid_client_metadata", "the request is too large")
		return
	}
	var req registrationRequest
	if err = json.Unmarshal(body, &req); err != nil {
		registrationError(w, http.StatusBadRequest, "invalid_client_metadata", "the request isn't a JSON object")
		return
	}
	rc, code, why := checkRegistration(&req)
	if code != "" {
		p.rt.Report(ctx, ActionRegister, "", auth.RejectFactor(auth.ReasonFactorInvalid))
		registrationError(w, http.StatusBadRequest, code, why)
		return
	}
	id, err := newRegisteredID()
	if err != nil {
		registrationError(w, http.StatusServiceUnavailable, "server_error", "the server is temporarily unavailable")
		return
	}
	now := p.rt.Now()
	rc.IssuedAt = now
	if err := p.storeRegistration(ctx, id, rc, now); err != nil {
		p.rt.Logger().LogAttrs(ctx, slog.LevelError, "oauth registration failed", slog.String("error", err.Error()))
		registrationError(w, http.StatusServiceUnavailable, "server_error", "the server is temporarily unavailable")
		return
	}
	grants := make([]string, len(rc.Grants))
	for i, g := range rc.Grants {
		grants[i] = string(g)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusCreated)
	//nolint:errcheck // the client left
	_ = json.NewEncoder(w).Encode(registrationResponse{
		ClientID: id, ClientIDIssuedAt: now.Unix(), ClientName: rc.Name, RedirectURIs: rc.RedirectURIs,
		GrantTypes: grants, ResponseTypes: []string{"code"}, TokenEndpointAuthMethod: "none",
		ApplicationType: rc.ApplicationType,
	})
}

// storeRegistration stores a registered client and records the event.
func (p *Provider) storeRegistration(ctx context.Context, id string, rc *registeredClient, now time.Time) error {
	data, err := json.Marshal(rc)
	if err != nil {
		return err
	}
	if err := p.factors.PutCeremony(ctx, auth.Ceremony{
		ID: registeredKey(id), Kind: ceremonyClient, Data: data, ExpiresAt: now.Add(p.registrationTTL()),
	}); err != nil {
		return err
	}
	return p.svc.RecordClientRegistration(ctx, auth.ClientRegistration{
		Client: id, Name: rc.Name, ApplicationType: rc.ApplicationType, RedirectURIs: rc.RedirectURIs,
	})
}

// checkRegistration applies the registration rules. It returns the
// client to store, or an RFC 7591 error code and description.
func checkRegistration(req *registrationRequest) (rc *registeredClient, code, why string) {
	switch {
	case (req.TokenEndpointAuthMethod != nil && *req.TokenEndpointAuthMethod != "none") || len(req.JWKS) > 0 || len(req.JWKSURI) > 0:
		return nil, "invalid_client_metadata", "only public clients may register: token_endpoint_auth_method none, no keys"
	case req.ApplicationType != "native" && req.ApplicationType != "web":
		return nil, "invalid_client_metadata", "application_type must be native or web"
	case req.ClientName == nil || !cleanName(*req.ClientName):
		return nil, "invalid_client_metadata", "client_name must be 1 to 100 bytes of text"
	case req.ResponseTypes != nil && !slices.Equal(req.ResponseTypes, []string{"code"}):
		return nil, "invalid_client_metadata", "response_types must be code"
	}
	grants, err := codeGrants(req.GrantTypes)
	if err != nil {
		return nil, "invalid_client_metadata", "grant_types must include authorization_code"
	}
	if !redirectsFit(req.RedirectURIs, req.ApplicationType == "native") {
		return nil, "invalid_redirect_uri",
			"register 1 to 10 redirect URIs: loopback http for a native client, https on other hosts for a web client"
	}
	return &registeredClient{
		Name: *req.ClientName, RedirectURIs: slices.Clone(req.RedirectURIs), ApplicationType: req.ApplicationType,
		Grants: grants,
	}, "", ""
}

// redirectsFit reports whether a registration's redirect URIs are 1 to
// 10 acceptable URIs, all loopback for a native client and none for a web
// client.
func redirectsFit(uris []string, native bool) bool {
	if len(uris) == 0 || len(uris) > maxRedirectURIs {
		return false
	}
	for _, u := range uris {
		if loopback, ok := redirectKind(u); !ok || loopback != native {
			return false
		}
	}
	return true
}

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// newRegisteredID returns "dcr_" and 32 random base62 characters, about
// 190 bits.
func newRegisteredID() (string, error) {
	var b strings.Builder
	b.WriteString(registeredPrefix)
	limit := big.NewInt(int64(len(base62)))
	for range registeredIDLen {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		b.WriteByte(base62[n.Int64()])
	}
	return b.String(), nil
}
