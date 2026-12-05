package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/descope/virtualwebauthn"
)

const origin = "https://conformance.test"

var rp = virtualwebauthn.RelyingParty{ID: "conformance.test", Name: "tensile-auth conformance", Origin: origin}

type response struct {
	Status       string `json:"status"`
	ErrorMessage string `json:"errorMessage"`
}

func call(t *testing.T, h http.Handler, path string, body []byte) (resp response, raw []byte) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("%s: %v in %s", path, err, raw)
	}
	return resp, raw
}

func mustOK(t *testing.T, h http.Handler, path string, body []byte) []byte {
	t.Helper()
	resp, raw := call(t, h, path, body)
	if resp.Status != "ok" {
		t.Fatalf("%s = %s", path, raw)
	}
	return raw
}

// wrap puts the tool's flat options back under publicKey for
// virtualwebauthn, which parses the browser shape.
func wrap(t *testing.T, flat []byte) string {
	t.Helper()
	b, err := json.Marshal(map[string]json.RawMessage{"publicKey": flat})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func newHandler(t *testing.T) http.Handler {
	t.Helper()
	h, err := newServer(origin, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func register(t *testing.T, h http.Handler, a *virtualwebauthn.Authenticator, username string) {
	t.Helper()
	opts := mustOK(t, h, "/attestation/options", []byte(`{"username":"`+username+`","displayName":"Alice"}`))
	po, err := virtualwebauthn.ParseAttestationOptions(wrap(t, opts))
	if err != nil {
		t.Fatal(err)
	}
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	a.Options.UserHandle = []byte(po.UserID)
	mustOK(t, h, "/attestation/result", []byte(virtualwebauthn.CreateAttestationResponse(rp, *a, cred, *po)))
	a.AddCredential(cred)
}

func assertion(t *testing.T, h http.Handler, a *virtualwebauthn.Authenticator, username string) []byte {
	t.Helper()
	opts := mustOK(t, h, "/assertion/options", []byte(`{"username":"`+username+`","userVerification":"required"}`))
	pa, err := virtualwebauthn.ParseAssertionOptions(wrap(t, opts))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(virtualwebauthn.CreateAssertionResponse(rp, *a, a.Credentials[len(a.Credentials)-1], *pa))
}

func TestRegisterTwoPasskeysAndSignIn(t *testing.T) {
	t.Parallel()
	h := newHandler(t)
	a := virtualwebauthn.NewAuthenticator()
	register(t, h, &a, "alice")

	// The options use the tool's flat shape.
	opts := mustOK(t, h, "/attestation/options", []byte(`{"username":"alice","displayName":"Alice"}`))
	var flat map[string]any
	if err := json.Unmarshal(opts, &flat); err != nil || flat["challenge"] == nil || flat["rp"] == nil || flat["publicKey"] != nil {
		t.Fatalf("attestation options aren't flat: %s", opts)
	}
	po, err := virtualwebauthn.ParseAttestationOptions(wrap(t, opts))
	if err != nil {
		t.Fatal(err)
	}
	if len(po.ExcludeCredentials) != 1 {
		t.Fatalf("second registration excludes %d credentials, want 1", len(po.ExcludeCredentials))
	}
	second := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	mustOK(t, h, "/attestation/result", []byte(virtualwebauthn.CreateAttestationResponse(rp, a, second, *po)))
	a.AddCredential(second)

	mustOK(t, h, "/assertion/result", assertion(t, h, &a, "alice"))
	// A discoverable sign-in works with an empty username.
	mustOK(t, h, "/assertion/result", assertion(t, h, &a, ""))
}

func TestFailuresUseTheToolsShape(t *testing.T) {
	t.Parallel()
	h := newHandler(t)
	a := virtualwebauthn.NewAuthenticator()
	register(t, h, &a, "alice")
	resp := assertion(t, h, &a, "alice")
	mustOK(t, h, "/assertion/result", resp)
	for name, body := range map[string][]byte{
		"replayed assertion": resp,
		"garbage":            []byte(`{"id":"x","response":{"clientDataJSON":"e30"}}`),
		"not JSON":           []byte(`nope`),
	} {
		if got, raw := call(t, h, "/assertion/result", body); got.Status != "failed" || got.ErrorMessage == "" {
			t.Errorf("%s: %s", name, raw)
		}
	}
	if got, raw := call(t, h, "/assertion/options", []byte(`{"username":"nobody"}`)); got.Status != "failed" {
		t.Errorf("unknown user: %s", raw)
	}
}
