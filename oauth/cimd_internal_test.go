package oauth

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

const docID = "https://client.example/oauth/client.json"

// TestCIMDDocumentRules checks the rules a client ID metadata document
// must follow (invariant 161).
func TestCIMDDocumentRules(t *testing.T) {
	t.Parallel()
	base := `"client_id":"` + docID + `","client_name":"Example","redirect_uris":["http://127.0.0.1/callback"]`
	good := map[string]string{
		"minimal":                 `{` + base + `}`,
		"none":                    `{` + base + `,"token_endpoint_auth_method":"none"}`,
		"chatgpt choices":         `{` + base + `,"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["none","private_key_jwt"],"jwks_uri":"https://client.example/jwks.json"}`,
		"refresh":                 `{` + base + `,"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"]}`,
		"response types":          `{` + base + `,"response_types":["code"]}`,
		"https redirect":          `{"client_id":"` + docID + `","client_name":"Web","redirect_uris":["https://client.example/cb"]}`,
		"unknown fields":          `{` + base + `,"logo_uri":"https://client.example/logo.png","client_uri":"https://client.example"}`,
		"unicode name":            `{"client_id":"` + docID + `","client_name":"Claude für dich","redirect_uris":["http://[::1]/cb"]}`,
		"null secret is no field": `{` + base + `,"client_secret":null}`,
	}
	for name, body := range good {
		c, err := parseClientMetadata(docID, []byte(body))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if c.ID != docID || !c.public() || c.FirstParty || c.Kind() != ClientMetadataDocument {
			t.Errorf("%s: client = %+v", name, c)
		}
	}
	if c, err := parseClientMetadata(docID, []byte(good["refresh"])); err != nil || !c.Refresh || !c.allows(GrantRefreshToken) || c.allows(GrantTokenExchange) {
		t.Errorf("refresh: client = %+v, %v", c, err)
	}
	if c, err := parseClientMetadata(docID, []byte(good["minimal"])); err != nil || c.Refresh || !c.Native {
		t.Errorf("minimal: client = %+v, %v; want no refresh, native", c, err)
	}
	bad := map[string]string{
		"not JSON":              `client_id`,
		"array":                 `[]`,
		"trailing":              `{` + base + `} {}`,
		"other client_id":       `{"client_id":"https://evil.example/c.json","client_name":"X","redirect_uris":["http://127.0.0.1/cb"]}`,
		"client_id case":        `{"client_id":"https://Client.example/oauth/client.json","client_name":"X","redirect_uris":["http://127.0.0.1/cb"]}`,
		"client_id slash":       `{"client_id":"` + docID + `/","client_name":"X","redirect_uris":["http://127.0.0.1/cb"]}`,
		"no client_id":          `{"client_name":"X","redirect_uris":["http://127.0.0.1/cb"]}`,
		"no name":               `{"client_id":"` + docID + `","redirect_uris":["http://127.0.0.1/cb"]}`,
		"empty name":            `{"client_id":"` + docID + `","client_name":" ","redirect_uris":["http://127.0.0.1/cb"]}`,
		"long name":             `{"client_id":"` + docID + `","client_name":"` + strings.Repeat("a", 101) + `","redirect_uris":["http://127.0.0.1/cb"]}`,
		"control in name":       `{"client_id":"` + docID + `","client_name":"Claude` + "\u0000" + `","redirect_uris":["http://127.0.0.1/cb"]}`,
		"bidi in name":          `{"client_id":"` + docID + `","client_name":"Claude` + "\u202e" + `","redirect_uris":["http://127.0.0.1/cb"]}`,
		"no redirects":          `{"client_id":"` + docID + `","client_name":"X"}`,
		"empty redirects":       `{"client_id":"` + docID + `","client_name":"X","redirect_uris":[]}`,
		"http redirect":         `{"client_id":"` + docID + `","client_name":"X","redirect_uris":["http://client.example/cb"]}`,
		"javascript redirect":   `{"client_id":"` + docID + `","client_name":"X","redirect_uris":["javascript:alert(1)"]}`,
		"custom scheme":         `{"client_id":"` + docID + `","client_name":"X","redirect_uris":["com.example.app:/cb"]}`,
		"fragment redirect":     `{"client_id":"` + docID + `","client_name":"X","redirect_uris":["https://client.example/cb#x"]}`,
		"userinfo redirect":     `{"client_id":"` + docID + `","client_name":"X","redirect_uris":["https://a@client.example/cb"]}`,
		"https loopback":        `{"client_id":"` + docID + `","client_name":"X","redirect_uris":["https://localhost/cb"]}`,
		"too many redirects":    `{"client_id":"` + docID + `","client_name":"X","redirect_uris":[` + strings.Repeat(`"https://c.example/cb",`, 10) + `"https://c.example/cb"]}`,
		"secret":                `{` + base + `,"client_secret":"s"}`,
		"secret expiry":         `{` + base + `,"client_secret_expires_at":0}`,
		"basic":                 `{` + base + `,"token_endpoint_auth_method":"client_secret_basic"}`,
		"post in list":          `{` + base + `,"token_endpoint_auth_methods_supported":["none","client_secret_post"]}`,
		"private_key_jwt only":  `{` + base + `,"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://client.example/jwks.json"}`,
		"list without none":     `{` + base + `,"token_endpoint_auth_methods_supported":["private_key_jwt"]}`,
		"jwks and jwks_uri":     `{` + base + `,"jwks":{"keys":[]},"jwks_uri":"https://client.example/jwks.json"}`,
		"no code grant":         `{` + base + `,"grant_types":["refresh_token"]}`,
		"no code response type": `{` + base + `,"response_types":["token"]}`,
		"name not a string":     `{"client_id":"` + docID + `","client_name":7,"redirect_uris":["http://127.0.0.1/cb"]}`,
	}
	for name, body := range bad {
		if c, err := parseClientMetadata(docID, []byte(body)); err == nil {
			t.Errorf("%s: accepted %+v", name, c)
		}
	}
}

// TestCIMDFetchRefusesBadURLs checks the rules on client ID URLs, which
// are checked before any fetch (invariant 160).
func TestCIMDFetchRefusesBadURLs(t *testing.T) {
	t.Parallel()
	for _, id := range []string{docID, "https://claude.ai/oauth/claude-code-client-metadata", "https://chatgpt.com/oauth/client.json", "https://client.example:443/c.json"} {
		if _, err := documentHost(id, false); err != nil {
			t.Errorf("documentHost(%q): %v", id, err)
		}
	}
	for _, id := range []string{
		"http://client.example/c.json", "https://client.example", "https://client.example/",
		"https://client.example/c.json#x", "https://client.example/c.json?x=1", "https://client.example/c.json?",
		"https://user@client.example/c.json", "https://client.example:8443/c.json", "https://client.example/a/../c.json",
		"https://client.example/./c.json", "https://client.example/%2e%2e/c.json", "https://client.example/a b",
		"https://client.example/" + strings.Repeat("a", 250), "HTTPS://client.example/c.json",
	} {
		if host, err := documentHost(id, false); err == nil {
			t.Errorf("documentHost(%q) = %q, want an error", id, host)
		}
	}
	if host, err := documentHost("https://Claude.AI/oauth/x", false); err != nil || host != "claude.ai" {
		t.Errorf("host = %q, %v; want claude.ai", host, err)
	}
}

func TestCacheLifetime(t *testing.T) {
	t.Parallel()
	now := time.Now()
	for _, tc := range []struct {
		header http.Header
		want   time.Duration
	}{
		{http.Header{}, cimdDefaultCache},
		{http.Header{"Cache-Control": {"public, max-age=300"}}, 5 * time.Minute},
		{http.Header{"Cache-Control": {"max-age=5"}}, cimdMinCache},
		{http.Header{"Cache-Control": {"max-age=999999999"}}, cimdMaxCache},
		{http.Header{"Cache-Control": {"no-store"}}, cimdMinCache},
		{http.Header{"Cache-Control": {"max-age=600, no-cache"}}, cimdMinCache},
		{http.Header{"Cache-Control": {"max-age=nope"}}, cimdDefaultCache},
		{http.Header{"Expires": {now.Add(2 * time.Hour).UTC().Format(http.TimeFormat)}}, 2 * time.Hour},
		{http.Header{"Expires": {now.Add(-time.Hour).UTC().Format(http.TimeFormat)}}, cimdMinCache},
	} {
		got := cacheLifetime(tc.header, now)
		if d := got - tc.want; d > time.Second || d < -time.Second {
			t.Errorf("cacheLifetime(%v) = %v, want %v", tc.header, got, tc.want)
		}
	}
}

// FuzzParseClientMetadata checks that the document parser never panics,
// and that every document it accepts describes a public client of the
// document's URL with only acceptable redirect URIs (invariant 161).
func FuzzParseClientMetadata(f *testing.F) {
	f.Add(`{"client_id":"` + docID + `","client_name":"Example","redirect_uris":["http://127.0.0.1/callback"]}`)
	f.Add(`{"client_id":"` + docID + `","client_name":"ChatGPT","redirect_uris":["https://chatgpt.com/cb"],` +
		`"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["none","private_key_jwt"],` +
		`"grant_types":["authorization_code","refresh_token"]}`)
	f.Add(`{"client_id":"` + docID + `","client_name":"X","redirect_uris":["javascript:alert(1)"]}`)
	f.Add(`{"client_id":null}`)
	f.Fuzz(func(t *testing.T, body string) {
		c, err := parseClientMetadata(docID, []byte(body))
		if err != nil {
			return
		}
		if c.ID != docID || !c.public() || c.FirstParty || !cleanName(c.Name) || !c.allows(GrantAuthorizationCode) ||
			c.allows(GrantDeviceCode) || c.allows(GrantTokenExchange) {
			t.Fatalf("accepted a bad client: %+v", c)
		}
		if len(c.Client.RedirectURIs) == 0 || len(c.Client.RedirectURIs) > maxRedirectURIs {
			t.Fatalf("accepted %d redirect URIs", len(c.Client.RedirectURIs))
		}
		for _, r := range c.Client.RedirectURIs {
			u, err := url.Parse(r)
			if err != nil || u.Fragment != "" || u.User != nil || !slices.Contains([]string{"http", "https"}, u.Scheme) {
				t.Fatalf("accepted redirect URI %q", r)
			}
			if _, ok := redirectKind(r); !ok {
				t.Fatalf("accepted redirect URI %q that redirectKind refuses", r)
			}
		}
	})
}
