package server

import (
	"errors"
	"net/http"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/oauth"
)

// consent serves the JSON behind the app's OAuth consent and device
// pages: the routes under /auth/oauth/ and /auth/device/, which the app
// calls through its proxy. They exist only when the OAuth provider is
// mounted.
type consent struct {
	p   *oauth.Provider
	now func() time.Time
}

func (c *consent) routes() []browserRoute {
	return []browserRoute{
		{"GET /auth/oauth/requests/{id}", "auth.oauth.request", c.request},
		{"POST /auth/oauth/requests/{id}/approve", "auth.oauth.approve", c.approve},
		{"POST /auth/oauth/requests/{id}/deny", "auth.oauth.deny", c.deny},
		{"GET /auth/device/{code}", "auth.device.request", c.device},
		{"POST /auth/device/{code}/approve", "auth.device.approve", c.approveDevice},
		{"POST /auth/device/{code}/deny", "auth.device.deny", c.denyDevice},
	}
}

// mountConsent registers the consent and device routes for a signed-in
// person, as mountBrowser does. The provider applies its own, stricter
// need when the person approves: a human sign-in within
// oauth.ApproveFreshFor, held after a recovery sign-in.
func mountConsent(mux *authhttp.Mux, svc *auth.Service, p *oauth.Provider) {
	c := &consent{p: p, now: svc.Runtime().Now}
	mountPersonRoutes(mux, c.routes())
}

// loginRequired answers an approval that the client asked a fresh
// sign-in for, with prompt=login or max_age.
var loginRequired = auth.Problem{
	Status: http.StatusForbidden, Code: "login_required", Title: "The app asked you to sign in again",
	Fix: "Sign in again, then approve the request.",
}

func writeConsentError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, oauth.ErrLoginRequired) {
		authhttp.WriteProblem(w, r, loginRequired)
		return
	}
	authhttp.Error(w, r, err)
}

type authorizationJSON struct {
	ID             string    `json:"id"`
	Client         string    `json:"client"`
	ClientName     string    `json:"client_name"`
	ClientKind     string    `json:"client_kind"`
	ClientHost     string    `json:"client_host,omitempty"`
	RedirectURI    string    `json:"redirect_uri"`
	RedirectHost   string    `json:"redirect_host"`
	Resource       string    `json:"resource,omitempty"`
	ResourceName   string    `json:"resource_name,omitempty"`
	Scopes         []string  `json:"scopes"`
	GrantedScopes  []string  `json:"granted_scopes"`
	WithheldScopes []string  `json:"withheld_scopes"`
	Warnings       []string  `json:"warnings"`
	LoginRequired  bool      `json:"login_required"`
	CreatedAt      time.Time `json:"created_at"`
	ExpiresAt      time.Time `json:"expires_at"`
}

func (c *consent) request(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	a, err := c.p.Authorization(r.Context(), r.PathValue("id"))
	if err != nil {
		writeConsentError(w, r, err)
		return
	}
	writeV1(w, http.StatusOK, authorizationJSON{
		ID: a.ID, Client: a.Client, ClientName: a.ClientName, ClientKind: string(a.ClientKind), ClientHost: a.ClientHost,
		RedirectURI: a.RedirectURI, RedirectHost: a.RedirectHost, Resource: a.Resource, ResourceName: a.ResourceName,
		Scopes: nonNilStrings(a.Scopes), GrantedScopes: nonNilStrings(a.Grantable(p)), WithheldScopes: nonNilStrings(a.Withheld(p)),
		Warnings: nonNilStrings(a.Warnings), LoginRequired: a.LoginRequired(p, c.now()),
		CreatedAt: a.CreatedAt, ExpiresAt: a.ExpiresAt,
	})
}

// redirectJSON is where the app's consent page sends the browser next.
type redirectJSON struct {
	RedirectTo string `json:"redirect_to"`
}

func (c *consent) approve(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	to, err := c.p.Approve(r.Context(), p, r.PathValue("id"))
	if err != nil {
		writeConsentError(w, r, err)
		return
	}
	writeV1(w, http.StatusOK, redirectJSON{RedirectTo: to})
}

func (c *consent) deny(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	to, err := c.p.Deny(r.Context(), r.PathValue("id"))
	if err != nil {
		writeConsentError(w, r, err)
		return
	}
	writeV1(w, http.StatusOK, redirectJSON{RedirectTo: to})
}

type deviceJSON struct {
	Client     string    `json:"client"`
	ClientName string    `json:"client_name"`
	Scopes     []string  `json:"scopes"`
	Requester  string    `json:"requester,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func (c *consent) device(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	d, err := c.p.DeviceRequest(r.Context(), p, r.PathValue("code"))
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeV1(w, http.StatusOK, deviceJSON{
		Client: d.Client, ClientName: d.ClientName, Scopes: nonNilStrings(d.Scopes), Requester: d.Requester,
		CreatedAt: d.CreatedAt, ExpiresAt: d.ExpiresAt,
	})
}

func (c *consent) approveDevice(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	if err := c.p.ApproveDevice(r.Context(), p, r.PathValue("code")); err != nil {
		authhttp.Error(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (c *consent) denyDevice(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	if err := c.p.DenyDevice(r.Context(), p, r.PathValue("code")); err != nil {
		authhttp.Error(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
