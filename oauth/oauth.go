// Package oauth is an OAuth 2 and OpenID Connect provider for an
// [auth.Service]. It serves the authorization code flow with PKCE, the
// device authorization grant (RFC 8628), refresh tokens, token exchange
// (RFC 8693), revocation (RFC 7009), introspection (RFC 7662), userinfo,
// discovery, and the signing keys of ID tokens.
//
// Every token it issues is an [auth.Service] session: access tokens are
// "tso_" tokens, refresh tokens "tsr_" tokens, and exchanged tokens agent
// session tokens ("tsa_"). They are revoked, audited, and looked up like
// any other session. The endpoints follow GitHub's paths, so the gh CLI's
// "gh auth login --hostname" works against an application that serves them
// and registers [GitHubCLI].
//
// The provider owns no screens. When a user must sign in or consent, the
// authorization endpoint redirects to the application's interaction page,
// which reads the request with [Provider.Authorization] and finishes it
// with [Provider.Approve] or [Provider.Deny]. The device page reads a user
// code with [Provider.DeviceRequest] and decides it with
// [Provider.ApproveDevice] or [Provider.DenyDevice].
//
// Only the authorization code flow issues tokens bound to a resource (RFC
// 8707), such as an MCP server in [Config.Resources]. The device flow
// refuses a request that names a resource with invalid_target, so MCP
// clients use the authorization code flow with PKCE.
//
// The package builds on zitadel/oidc for routing, request parsing, client
// authentication, redirect validation, and error responses, and on
// go-jose for signing ID tokens.
package oauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/op"

	auth "tensile.tools/auth"
	"tensile.tools/auth/dpop"
)

// Endpoint paths. They are GitHub's, so the gh CLI finds them.
const (
	PathDiscovery = "/.well-known/openid-configuration"
	// PathMetadata serves the same document as PathDiscovery, at the
	// OAuth 2.0 authorization server metadata URI (RFC 8414), which MCP
	// clients try first.
	PathMetadata      = "/.well-known/oauth-authorization-server"
	PathAuthorize     = "/login/oauth/authorize"
	PathToken         = "/login/oauth/access_token" //nolint:gosec // G101: a path, not a credential
	PathDeviceCode    = "/login/device/code"
	PathKeys          = "/login/oauth/keys"
	PathUserinfo      = "/login/oauth/userinfo"
	PathRevoke        = "/login/oauth/revoke"
	PathIntrospect    = "/login/oauth/introspect"
	DefaultDevicePage = "/login/device"
)

// Actions passed to the limiter, and recorded with failed attempts.
const (
	ActionToken        = "oauth.token" //nolint:gosec // G101: an action name, not a credential
	ActionDeviceCode   = "oauth.device_code"
	ActionDeviceVerify = "oauth.device_verify"
	ActionRevoke       = "oauth.revoke"
	// ActionIntrospect limits introspection, which resource servers may
	// call for every request: give it a higher limit than sign-in.
	ActionIntrospect = "oauth.introspect"
)

// Lifetimes and sizes.
const (
	// RequestTTL is how long an authorization request waits for the user
	// to sign in and consent.
	RequestTTL = 10 * time.Minute
	// CodeTTL is how long an authorization code is valid.
	CodeTTL = time.Minute
	// DeviceCodeTTL is how long a device code waits for approval.
	DeviceCodeTTL = 15 * time.Minute
	// DeviceInterval is how often a device may poll for its token.
	DeviceInterval = 5 * time.Second
	// IDTokenTTL is the lifetime of ID tokens.
	IDTokenTTL = time.Hour
)

// GrantType is an OAuth grant type a client may use.
type GrantType string

// Grant types.
const (
	GrantAuthorizationCode GrantType = "authorization_code"
	GrantRefreshToken      GrantType = "refresh_token"
	GrantDeviceCode        GrantType = "urn:ietf:params:oauth:grant-type:device_code"
	GrantTokenExchange     GrantType = "urn:ietf:params:oauth:grant-type:token-exchange" //nolint:gosec // G101: a grant type
)

// OpenID Connect scopes. They don't need to be held by the approving
// session; every other scope does.
const (
	ScopeOpenID        = "openid"
	ScopeProfile       = "profile"
	ScopeEmail         = "email"
	ScopeOfflineAccess = "offline_access"
)

var protocolScopes = []string{ScopeEmail, ScopeOfflineAccess, ScopeOpenID, ScopeProfile}

func isProtocolScope(s string) bool { return slices.Contains(protocolScopes, s) }

// Client is an application allowed to obtain tokens.
type Client struct {
	// ID is the client_id. Required.
	ID string
	// Name is shown on the consent and device pages. Required.
	Name string
	// SecretHashes are the SHA-256 digests of the client's valid secrets,
	// from [HashSecret]. More than one allows rotation. A client without
	// secrets is public: it can't keep a secret, so any client_secret it
	// sends is ignored, and it must use PKCE.
	SecretHashes [][32]byte
	// RedirectURIs must match exactly, except that a loopback URI of a
	// Native client matches any port (RFC 8252).
	RedirectURIs []string
	// Native marks an application on the user's device, such as a CLI,
	// which may redirect to loopback addresses.
	Native bool
	// Grants the client may use. Required.
	Grants []GrantType
	// Scopes is the most the client may obtain. Empty means any scope.
	Scopes []string
	// AccessTTL is the lifetime of access tokens; see auth.GrantSpec.
	AccessTTL time.Duration
	// Refresh issues refresh tokens with access tokens.
	Refresh bool
	// FirstParty skips the consent page when the user is signed in and
	// recently enough authenticated. Use it only for the application's own
	// clients.
	FirstParty bool
}

// HashSecret returns the digest of a client secret, for
// Client.SecretHashes. Secrets must be random, with at least 128 bits of
// entropy, as from [auth.Token] or crypto/rand.
func HashSecret(secret string) [32]byte { return sha256.Sum256([]byte(secret)) }

// GitHubCLIClientID is the client ID that the gh CLI sends to every host.
const GitHubCLIClientID = "178c6fc778ccc68e1d6a"

// GitHubCLI returns the gh CLI's client: public, because gh embeds its
// secret in a public binary; allowed the device flow, and the code flow
// with loopback redirects as a fallback; and given long-lived access
// tokens without refresh tokens, because gh never refreshes.
func GitHubCLI() Client {
	return Client{
		ID:           GitHubCLIClientID,
		Name:         "GitHub CLI",
		RedirectURIs: []string{"http://127.0.0.1/callback", "http://localhost/"},
		Native:       true,
		Grants:       []GrantType{GrantDeviceCode, GrantAuthorizationCode},
	}
}

// Config configures a [Provider].
type Config struct {
	// Issuer is the provider's URL, for example "https://tensile.example".
	// It must use https, except for localhost during development, and have
	// no path, query, or fragment. Endpoint URLs are built from it.
	Issuer string
	// Clients that may obtain tokens.
	Clients []Client
	// SigningKey signs ID tokens: an *rsa.PrivateKey of at least 2048 bits
	// (RS256, which every OpenID client supports) or an *ecdsa.PrivateKey
	// on P-256 (ES256).
	SigningKey crypto.Signer
	// KeyID names SigningKey in the key set. Required.
	KeyID string
	// Interaction is the URL of the application's page that signs the user
	// in and asks for consent. The provider appends "?request=<id>".
	// Required for the code flow.
	Interaction string
	// DevicePage is the path of the application's device page, where users
	// enter a user code. Default [DefaultDevicePage].
	DevicePage string
	// Claims returns the claims for a user's ID tokens and userinfo, given
	// the granted scopes, for example "email" when scopes holds "email".
	// Optional; "sub" is always the user ID.
	Claims func(ctx context.Context, u auth.UserID, scopes []string) (map[string]any, error)
	// DPoP checks DPoP proofs (RFC 9449) at the token endpoint for token
	// exchange. With it, an exchange that carries a DPoP header issues an
	// agent token bound to the proof's key, with token_type "DPoP", and
	// exchanging a bound subject token needs a proof from its key that
	// covers it with ath. Optional; without it, the header is ignored and
	// bound subject tokens can't be exchanged.
	DPoP *dpop.Verifier
	// Resources lists the protected resources (RFC 8707), such as MCP
	// servers, that clients may name with the resource parameter. A
	// request that names another resource fails with invalid_target. A
	// grant without a resource gets tokens without an audience, which
	// resource servers such as mcpauth refuse.
	Resources []Resource
	// CIMD configures client ID metadata documents. The zero value accepts
	// documents from DefaultCIMDHosts.
	CIMD CIMDConfig
	// Registration turns on dynamic client registration (RFC 7591) at
	// PathRegister. Nil, the default, leaves it off.
	Registration *RegistrationConfig
}

// Provider serves the OAuth and OpenID Connect endpoints. It is safe for
// concurrent use.
type Provider struct {
	svc     *auth.Service
	rt      auth.Runtime
	factors auth.FactorStore
	devices auth.DeviceStore
	cfg     Config
	issuer  *url.URL
	clients map[string]*client
	// resources holds Config.Resources by canonical URI.
	resources map[string]*Resource
	cimd      *cimdCache
	signer    jose.Signer
	alg       jose.SignatureAlgorithm
	keys      jose.JSONWebKeySet
	handler   http.Handler
}

// New returns a provider that issues tokens from svc. factors holds
// authorization requests and codes as ceremonies; devices holds device
// codes. Both are usually the same store as svc's.
func New(svc *auth.Service, factors auth.FactorStore, devices auth.DeviceStore, cfg Config) (*Provider, error) {
	if svc == nil || factors == nil || devices == nil {
		return nil, fmt.Errorf("%w: nil service or store", auth.ErrInvalidInput)
	}
	issuer, err := parseIssuer(cfg.Issuer)
	if err != nil {
		return nil, err
	}
	if cfg.DevicePage == "" {
		cfg.DevicePage = DefaultDevicePage
	}
	p := &Provider{
		svc: svc, rt: svc.Runtime(), factors: factors, devices: devices, cfg: cfg, issuer: issuer,
		clients: map[string]*client{},
	}
	if keyErr := p.setKey(cfg.SigningKey, cfg.KeyID); keyErr != nil {
		return nil, keyErr
	}
	resources, err := newResources(cfg.Resources)
	if err != nil {
		return nil, err
	}
	p.resources = resources
	switch cfg.CIMD.Mode {
	case CIMDAllowlist, CIMDOff, CIMDOpen:
	default:
		return nil, fmt.Errorf("%w: unknown CIMD mode %d", auth.ErrInvalidInput, cfg.CIMD.Mode)
	}
	p.cimd = newCIMDCache(cfg.CIMD)
	for i := range cfg.Clients {
		c, err := newClient(&cfg.Clients[i])
		if err != nil {
			return nil, err
		}
		if _, dup := p.clients[c.ID]; dup {
			return nil, fmt.Errorf("%w: client %q is configured twice", auth.ErrInvalidInput, c.ID)
		}
		if slices.Contains(c.Grants, GrantAuthorizationCode) && cfg.Interaction == "" {
			return nil, fmt.Errorf("%w: client %q uses the code flow, which needs Config.Interaction",
				auth.ErrInvalidInput, c.ID)
		}
		p.clients[c.ID] = c
	}
	p.handler = p.withMetadata(errorPages(op.RegisterServer(&server{p: p}, p.endpoints()), p.issuer.String(), cfg.Interaction))
	return p, nil
}

func parseIssuer(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Host == "" || u.User != nil:
		return nil, fmt.Errorf("%w: Issuer must be an absolute URL", auth.ErrInvalidInput)
	case u.Scheme != "https" && (u.Scheme != "http" || u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1"):
		return nil, fmt.Errorf("%w: Issuer must use https", auth.ErrInvalidInput)
	case strings.TrimSuffix(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "":
		return nil, fmt.Errorf("%w: Issuer must have no path, query, or fragment", auth.ErrInvalidInput)
	}
	u.Path = ""
	return u, nil
}

func (p *Provider) setKey(key crypto.Signer, kid string) error {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < 2048 {
			return fmt.Errorf("%w: RSA signing keys need at least 2048 bits", auth.ErrInvalidInput)
		}
		p.alg = jose.RS256
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return fmt.Errorf("%w: ECDSA signing keys must use P-256", auth.ErrInvalidInput)
		}
		p.alg = jose.ES256
	default:
		return fmt.Errorf("%w: SigningKey must be an *rsa.PrivateKey or an *ecdsa.PrivateKey", auth.ErrInvalidInput)
	}
	if kid == "" {
		return fmt.Errorf("%w: KeyID is required", auth.ErrInvalidInput)
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: p.alg, Key: jose.JSONWebKey{Key: key, KeyID: kid, Algorithm: string(p.alg)}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return fmt.Errorf("oauth: creating the ID token signer: %w", err)
	}
	p.signer = signer
	p.keys = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: key.Public(), KeyID: kid, Algorithm: string(p.alg), Use: "sig",
	}}}
	return nil
}

func (p *Provider) endpoints() op.Endpoints {
	return op.Endpoints{
		Authorization:       op.NewEndpoint(PathAuthorize),
		Token:               op.NewEndpoint(PathToken),
		Introspection:       op.NewEndpoint(PathIntrospect),
		Userinfo:            op.NewEndpoint(PathUserinfo),
		Revocation:          op.NewEndpoint(PathRevoke),
		JwksURI:             op.NewEndpoint(PathKeys),
		DeviceAuthorization: op.NewEndpoint(PathDeviceCode),
	}
}

// Issuer returns the provider's issuer URL.
func (p *Provider) Issuer() string { return p.issuer.String() }

// url returns the absolute URL of path on the issuer.
func (p *Provider) url(path string) string {
	u := *p.issuer
	u.Path = path
	return u.String()
}

// Handler serves every endpoint of the provider. The authorization
// endpoint needs the signed-in user: wrap it, and only it, in
// authhttp.Middleware, or use [Provider.Register].
func (p *Provider) Handler() http.Handler { return p.handler }

// Register adds the provider's endpoints to mux. session wraps the
// authorization endpoint so that it sees the signed-in user's cookie
// session, for example authhttp.Middleware(svc). The other endpoints
// authenticate clients and tokens themselves, so session doesn't wrap
// them.
func (p *Provider) Register(mux *http.ServeMux, session func(http.Handler) http.Handler) {
	if session == nil {
		session = func(h http.Handler) http.Handler { return h }
	}
	mux.Handle(PathAuthorize, session(p.handler))
	if p.registrationOn() {
		mux.Handle(PathRegister, p.handler)
	}
	for _, path := range []string{
		PathDiscovery, PathMetadata, PathToken, PathDeviceCode, PathKeys, PathUserinfo, PathRevoke, PathIntrospect,
	} {
		mux.Handle(path, p.handler)
	}
}

// client is a client, adapted to zitadel/oidc's op.Client.
type client struct {
	Client
	// kind is where the client came from; empty means configured.
	kind ClientKind
}

// Kind returns where the client came from.
func (c *client) Kind() ClientKind {
	if c.kind == "" {
		return ClientConfigured
	}
	return c.kind
}

// dynamic reports whether the client came from a metadata document or
// registration rather than the configuration. Dynamic clients never skip
// consent and need a registered resource.
func (c *client) dynamic() bool { return c.Kind() != ClientConfigured }

// lookupClient returns the client with the given ID: a configured client,
// or a document client. It returns errUnknownClient, or
// errClientUnavailable when a document couldn't be fetched for now.
func (p *Provider) lookupClient(ctx context.Context, id string) (*client, error) {
	if c := p.clients[id]; c != nil {
		return c, nil
	}
	if isDocumentURL(id) {
		return p.documentClient(ctx, id)
	}
	return p.registeredClientByID(ctx, id)
}

// cimdSupported reports whether the provider can serve document clients:
// CIMD is on and a resource is registered for them to name.
func (p *Provider) cimdSupported() bool { return p.cimd.mode != CIMDOff && len(p.resources) > 0 }

func newClient(c *Client) (*client, error) {
	switch {
	case c.ID == "" || len(c.ID) > 255 || strings.ContainsAny(c.ID, " \t\r\n:"):
		return nil, fmt.Errorf("%w: client ID %q must be 1 to 255 characters without spaces or colons",
			auth.ErrInvalidInput, c.ID)
	case c.Name == "":
		return nil, fmt.Errorf("%w: client %q needs a Name", auth.ErrInvalidInput, c.ID)
	case len(c.Grants) == 0:
		return nil, fmt.Errorf("%w: client %q needs at least one grant", auth.ErrInvalidInput, c.ID)
	case slices.Contains(c.Grants, GrantAuthorizationCode) && len(c.RedirectURIs) == 0:
		return nil, fmt.Errorf("%w: client %q uses the code flow but has no redirect URIs", auth.ErrInvalidInput, c.ID)
	}
	for _, g := range c.Grants {
		switch g {
		case GrantAuthorizationCode, GrantRefreshToken, GrantDeviceCode, GrantTokenExchange:
		default:
			return nil, fmt.Errorf("%w: client %q has unknown grant %q", auth.ErrInvalidInput, c.ID, g)
		}
	}
	cp := *c
	cp.SecretHashes = slices.Clone(c.SecretHashes)
	cp.RedirectURIs = slices.Clone(c.RedirectURIs)
	cp.Grants = slices.Clone(c.Grants)
	cp.Scopes = slices.Clone(c.Scopes)
	return &client{Client: cp}, nil
}

func (c *client) public() bool { return len(c.SecretHashes) == 0 }

func (c *client) allows(g GrantType) bool { return slices.Contains(c.Grants, g) }

// allowed reports whether the client may hold scope.
func (c *client) allowed(scope string) bool {
	return len(c.Scopes) == 0 || slices.Contains(c.Scopes, scope)
}

// narrow returns the scopes in requested that the client may hold.
func (c *client) narrow(requested []string) []string {
	out := make([]string, 0, len(requested))
	for _, s := range requested {
		if c.allowed(s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

// ApproveFreshFor is how recently the human must have authenticated to
// approve a request: the tokens can outlive the session by up to a year.
// A request that needs a fresher sign-in fails with
// auth.ErrStepUpRequired; send the user through step-up and retry.
const ApproveFreshFor = auth.PATFreshFor

// NeedApprove is the need that approving an authorization or device
// request checks. auth.WithNeeds tightens it by Action. It sets Bridged,
// so a session from the application's own login (authhttp.Bridge) can
// approve when the application's sign-in is recent enough; consent is
// never skipped because of it.
var NeedApprove = auth.Need{Action: "oauth.approve", Assurance: auth.AssuranceSingle, Within: ApproveFreshFor, Human: true, HoldAfterRecovery: true, Bridged: true}

// ErrLoginRequired means the user must sign in again before approving an
// authorization request, because the client sent prompt=login or max_age.
var ErrLoginRequired = errors.New("oauth: the user must sign in again")
