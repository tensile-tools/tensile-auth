package server

import (
	"crypto"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/dpop"
	"tensile.tools/auth/internal/resourceuri"
	"tensile.tools/auth/oauth"
)

// grantNames maps the configuration's grant names to the provider's.
var grantNames = map[string]oauth.GrantType{
	"authorization_code": oauth.GrantAuthorizationCode,
	"refresh_token":      oauth.GrantRefreshToken,
	"device_code":        oauth.GrantDeviceCode,
	"token_exchange":     oauth.GrantTokenExchange,
}

// resolveOAuth fills the provider's defaults from the origins.
func resolveOAuth(cfg *Config) {
	o := &cfg.OAuth
	if !o.Enabled || len(cfg.Origins) == 0 {
		return
	}
	if o.Issuer == "" {
		o.Issuer = cfg.Origins[0]
	}
	if o.Interaction == "" {
		o.Interaction = strings.TrimSuffix(cfg.Origins[0], "/") + "/oauth/consent"
	}
}

// checkOAuth returns the refusals for [oauth]: an http:// issuer outside
// localhost, a resource that isn't an absolute https URI, and clients the
// provider would refuse.
func checkOAuth(cfg *Config, m mode) []error {
	o := &cfg.OAuth
	if !o.Enabled {
		if len(o.Clients) > 0 || len(o.Resources) > 0 {
			return []error{errors.New("oauth lists clients or resources, but oauth.enabled is false: set it to true, or remove them")}
		}
		return nil
	}
	var errs []error
	if m == modeDev {
		errs = append(errs, errors.New("oauth.enabled is set, but dev keeps no signing key: run serve with a database"))
	}
	if u, err := url.Parse(o.Issuer); err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !isLocalhost(u.Hostname()))) {
		errs = append(errs, errors.New("oauth.issuer must be an https:// URL, or http:// on localhost"))
	}
	errs = append(errs, checkResources(o.Resources)...)
	if _, err := oauthClients(o.Clients); err != nil {
		errs = append(errs, err)
	}
	return errs
}

// checkResources refuses a resource that the OAuth provider refuses: one
// that isn't an absolute https URI, or http on a loopback host for
// development, without user info, a query, or a fragment.
func checkResources(resources []OAuthResource) []error {
	var errs []error
	for _, r := range resources {
		if _, err := resourceuri.Canonical(r.URI); err != nil {
			errs = append(errs, fmt.Errorf("oauth resource %q must be an absolute https:// URI, or http:// on localhost, without a query or fragment", r.URI))
		}
	}
	return errs
}

// oauthClients converts the configured clients.
func oauthClients(in []OAuthClient) ([]oauth.Client, error) {
	out := make([]oauth.Client, 0, len(in))
	for i := range in {
		c := &in[i]
		oc := oauth.Client{
			ID: c.ID, Name: c.Name, RedirectURIs: c.RedirectURIs, Native: c.Native, Scopes: c.Scopes,
			AccessTTL: c.AccessTTL.Duration, Refresh: c.Refresh, FirstParty: c.FirstParty,
		}
		for _, g := range c.Grants {
			gt, ok := grantNames[g]
			if !ok {
				return nil, fmt.Errorf("oauth client %q: grant %q isn't authorization_code, refresh_token, device_code, or token_exchange", c.ID, g)
			}
			oc.Grants = append(oc.Grants, gt)
		}
		for _, h := range c.SecretSHA256 {
			b, err := hex.DecodeString(h)
			if err != nil || len(b) != 32 {
				return nil, fmt.Errorf("oauth client %q: secret_sha256 holds a value that isn't 64 hex digits", c.ID)
			}
			oc.SecretHashes = append(oc.SecretHashes, [32]byte(b))
		}
		out = append(out, oc)
	}
	return out, nil
}

// newProvider returns the deps hook that builds the provider from the
// configuration, signing ID tokens with the OpenID Connect key that is
// current when the server starts.
func newProvider(cfg *Config, d *deps) func(*auth.Service) (*oauth.Provider, error) {
	return func(svc *auth.Service) (*oauth.Provider, error) {
		o := &cfg.OAuth
		clients, err := oauthClients(o.Clients)
		if err != nil {
			return nil, err
		}
		devices, ok := d.factors.(auth.DeviceStore)
		if !ok {
			return nil, errors.New("the store keeps no device codes")
		}
		key, err := d.keys.oidcSigningKey(time.Now())
		if err != nil {
			return nil, err
		}
		signer, ok := key.Key.(crypto.Signer)
		if !ok {
			return nil, errors.New("the OpenID Connect key can't sign")
		}
		proofs, err := dpop.New(dpop.WithOrigin(o.Issuer), dpop.WithReplays(d.replays), dpop.WithClock(svc.Runtime().Now))
		if err != nil {
			return nil, err
		}
		resources := make([]oauth.Resource, 0, len(o.Resources))
		for _, r := range o.Resources {
			resources = append(resources, oauth.Resource{URI: r.URI, Name: r.Name, Scopes: r.Scopes})
		}
		return oauth.New(svc, d.factors, devices, oauth.Config{
			Issuer: o.Issuer, Clients: clients, SigningKey: signer, KeyID: key.KeyID,
			Interaction: o.Interaction, DevicePage: o.DevicePage, DPoP: proofs, Resources: resources,
		})
	}
}

// mountProvider registers the provider's endpoints. They check their own
// clients and tokens, so each is Public to the Mux, whose middleware
// still runs first so the authorization endpoint sees the cookie session.
// The key set comes from the server's keys, so it carries the next and
// previous keys during a rotation.
func mountProvider(mux *authhttp.Mux, p *oauth.Provider, keys *keySet) {
	endpoints := http.NewServeMux()
	p.Register(endpoints, nil)
	for _, path := range []string{
		oauth.PathAuthorize, oauth.PathToken, oauth.PathDeviceCode, oauth.PathDiscovery, oauth.PathMetadata,
		oauth.PathUserinfo, oauth.PathRevoke, oauth.PathIntrospect,
	} {
		mux.Handle(path, authhttp.Public, endpoints)
	}
	mux.HandleFunc("GET "+oauth.PathKeys, authhttp.Public, func(w http.ResponseWriter, _ *http.Request) {
		set, err := keys.oidcKeySet(time.Now())
		if err != nil {
			http.Error(w, "the key set isn't available", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		if err := json.NewEncoder(w).Encode(set); err != nil {
			return // the caller went away
		}
	})
}
