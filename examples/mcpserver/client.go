package main

import (
	_ "embed"
	"net/http"
	"strings"
	"time"

	"tensile.tools/auth/oauth"
)

// WebClientID is the client ID of the browser MCP client at /client.
const WebClientID = "notes-web-client"

//go:embed client.html
var clientHTML string

//go:embed client.js
var clientJS []byte

// webClient returns the browser client's registration: a public client
// that uses PKCE and returns to /client on the issuer. On an http issuer,
// which the provider allows only on localhost, the client is native,
// because only a native client may redirect to http (RFC 8252).
func webClient(issuer string) oauth.Client {
	return oauth.Client{
		ID:           WebClientID,
		Name:         "Notes web client",
		Native:       strings.HasPrefix(issuer, "http://"),
		RedirectURIs: []string{strings.TrimSuffix(issuer, "/") + "/client"},
		Grants:       []oauth.GrantType{oauth.GrantAuthorizationCode},
		Scopes:       Scopes,
		// A browser keeps the token in sessionStorage, so keep it short.
		AccessTTL: time.Hour,
	}
}

// clientPage serves the browser MCP client. It runs the whole MCP
// authorization flow in the page, so you can watch each step: the 401
// challenge, the metadata documents, the consent, the token exchange, and
// the tool calls.
func clientPage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_, _ = w.Write([]byte(clientHTML)) //nolint:errcheck // the client went away; nothing to do
}

func clientScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(clientJS) //nolint:errcheck // the client went away; nothing to do
}
