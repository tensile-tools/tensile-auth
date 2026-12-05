package main

// provider.go: the OAuth provider. It signs in the CLI in cmd/errands
// with the device flow, the way gh auth login works, and issues the
// tokens of MCP clients.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"os"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/oauth"
	"tensile.tools/auth/sqlitestore"
)

// cliClientID is the client ID of the CLI in cmd/errands.
const cliClientID = "errands-cli"

// newProvider builds the OAuth provider. Its ID-token signing key lives
// in data, so tokens stay valid across restarts.
func newProvider(svc *auth.Service, store *sqlitestore.Store, origin string, data *os.Root) (*oauth.Provider, error) {
	der, err := loadOrCreateKey(data, "oauth-signing.key", func() ([]byte, error) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		return x509.MarshalPKCS1PrivateKey(key), nil
	})
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		return nil, err
	}
	return oauth.New(svc, store, store, oauth.Config{
		Issuer: origin,
		Clients: []oauth.Client{{
			ID:     cliClientID,
			Name:   "Errands CLI",
			Native: true,
			Grants: []oauth.GrantType{oauth.GrantDeviceCode},
			Scopes: []string{ScopeRead, ScopeWrite},
		}},
		SigningKey:  key,
		KeyID:       "errands-1",
		Interaction: origin + "/login/oauth/consent",
		// The MCP server is a protected resource (RFC 8707): its tokens
		// carry it as their audience, and mcpauth refuses others. MCP
		// clients such as Claude Code identify themselves with a client ID
		// metadata document, which the provider's default allowlist
		// accepts, so they need no registration.
		Resources: []oauth.Resource{{
			URI:    origin + "/mcp",
			Name:   "Errands",
			Scopes: []string{ScopeRead, ScopeWrite},
		}},
	})
}

// mountProvider mounts the provider's endpoints, and the device and
// consent pages that a signed-in person uses to approve a client.
func (a *App) mountProvider(mux *authhttp.Mux) {
	endpoints := http.NewServeMux()
	a.provider.Register(endpoints, nil)
	// The endpoints check their own credentials, so each one is Public.
	// The auth mux's middleware still runs first, so the authorization
	// endpoint sees the person's cookie session.
	for _, path := range []string{
		oauth.PathAuthorize, oauth.PathToken, oauth.PathDeviceCode, oauth.PathDiscovery, oauth.PathMetadata,
		oauth.PathKeys, oauth.PathUserinfo, oauth.PathRevoke, oauth.PathIntrospect,
	} {
		mux.Handle(path, authhttp.Public, endpoints)
	}
	approve := authhttp.Need(auth.Need{Action: "oauth.approve", Human: true, Scopes: []string{ScopeAdmin}})
	// The device page's form changes nothing, so anyone may open it:
	// signed out, it asks the person to sign in first. Submitting a code
	// needs a signed-in person.
	mux.HandleFunc("GET "+oauth.DefaultDevicePage, authhttp.Public, a.deviceForm)
	mux.HandleFunc("POST "+oauth.DefaultDevicePage, approve, a.requirePerson(a.devicePage))
	mux.HandleFunc(consentPage, approve, a.requirePerson(a.consentPage))
}

// consentPage is the path of the page where a person approves an
// authorization code request.
const consentPage = "/login/oauth/consent"

// signInHref links to the sign-in page with back as return_to, so the
// person comes back to it after sign-in.
func signInHref(back string) string {
	back, ok := authhttp.SafeReturnTo(back)
	if !ok {
		return "/signin"
	}
	return "/signin?" + url.Values{authhttp.ReturnToParam: {back}}.Encode()
}

// deviceForm asks a signed-in person for the code the CLI shows, and
// asks a signed-out person to sign in first.
func (a *App) deviceForm(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.FromContext(r.Context())
	data := map[string]any{"Code": r.FormValue("user_code"), "SignIn": signInHref(r.URL.RequestURI())}
	if !ok || p.Kind != auth.SessionHuman {
		data["SignedOut"] = true
	}
	a.render(w, r, "device.html", data)
}

// devicePage takes the code a signed-in person entered, then approves or
// denies the CLI.
func (a *App) devicePage(w http.ResponseWriter, r *http.Request) {
	code := r.FormValue("user_code")
	signIn := signInHref(oauth.DefaultDevicePage + "?" + url.Values{"user_code": {code}}.Encode())
	if code == "" {
		a.render(w, r, "device.html", map[string]any{"Code": code, "SignIn": signIn})
		return
	}
	ctx, p := r.Context(), principalFrom(r)
	var err error
	switch r.PostFormValue("decision") {
	case "approve":
		err = a.provider.ApproveDevice(ctx, p, code)
	case "deny":
		err = a.provider.DenyDevice(ctx, p, code)
	default:
		req, lookupErr := a.provider.DeviceRequest(ctx, p, code)
		if lookupErr == nil {
			a.render(w, r, "device-confirm.html", map[string]any{"Code": code, "Request": req})
			return
		}
		err = lookupErr
	}
	switch {
	case err == nil:
		a.render(w, r, "device-done.html", map[string]any{"Approved": r.PostFormValue("decision") == "approve"})
	case errors.Is(err, auth.ErrStepUpRequired):
		// Approving a device needs a recent sign-in, because its tokens
		// can outlive this session.
		a.render(w, r, "device.html", map[string]any{"Code": code, "SignIn": signIn, "Error": "Approving a device needs a recent sign-in. Sign in again, then enter the code.", "Reauth": true})
	case errors.Is(err, auth.ErrFactorRejected), errors.Is(err, auth.ErrThrottled):
		a.render(w, r, "device.html", map[string]any{"Code": code, "SignIn": signIn, "Error": "That code isn't valid. Check it and try again."})
	default:
		a.log.ErrorContext(ctx, "device approval failed", slogError(err))
		a.renderStatus(w, r, http.StatusInternalServerError, "message.html", map[string]any{"Title": "The device wasn’t connected.", "Text": "Something went wrong on our side. Start again from the CLI."})
	}
}

// consentPage approves or denies an authorization code request, for
// example from an MCP client.
func (a *App) consentPage(w http.ResponseWriter, r *http.Request) {
	ctx, id := r.Context(), r.FormValue("request")
	req, err := a.provider.Authorization(ctx, id)
	if err != nil {
		a.renderStatus(w, r, http.StatusNotFound, "message.html", map[string]any{"Title": "This request expired.", "Text": "Start again from the application that sent you here."})
		return
	}
	if r.Method != http.MethodPost {
		a.render(w, r, "consent.html", map[string]any{"Request": req})
		return
	}
	var to string
	if r.PostFormValue("decision") == "approve" {
		to, err = a.provider.Approve(ctx, principalFrom(r), id)
	} else {
		to, err = a.provider.Deny(ctx, id)
	}
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	http.Redirect(w, r, to, http.StatusFound)
}
