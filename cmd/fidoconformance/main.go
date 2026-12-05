// Command fidoconformance serves the passkey package through the REST API
// that the FIDO Alliance conformance tool's server tests call, so a person
// can run those tests by hand before a release.
//
// To start it, run:
//
//	go run ./cmd/fidoconformance -addr localhost:8443 -origin http://localhost:8443
//
// Then point the tool's "FIDO2 Server - MDS3 Tests" at the address. See
// README.md in this directory for the steps and the tests that fail by
// design.
//
// The tool identifies users by username, and the library signs in only
// with discoverable passkeys. The server bridges the two: it gives each
// username one session, registers further passkeys through that session,
// and runs a username sign-in as a step-up of that session, which limits
// the allowed credentials to the user's own.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/passkey"
)

const maxBody = 64 << 10

func main() {
	addr := flag.String("addr", "localhost:8443", "address to listen on")
	origin := flag.String("origin", "http://localhost:8443", "origin the conformance tool uses")
	flag.Parse()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	h, err := newServer(*origin, log)
	if err != nil {
		log.Error("starting the server failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
	srv := &http.Server{Addr: *addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	log.Info("listening", slog.String("url", *origin))
	if err := srv.ListenAndServe(); err != nil {
		log.Error("serving failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

type server struct {
	log *slog.Logger
	svc *auth.Service
	pk  *passkey.Passkeys

	mu    sync.Mutex
	users map[string]auth.Principal // by username, once registered
	// pending maps a challenge to the username that began a registration
	// or a username sign-in, so the result step knows whose ceremony it is.
	pending map[string]string
}

func newServer(origin string, log *slog.Logger, opts ...auth.Option) (http.Handler, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("invalid origin")
	}
	store := memstore.New()
	svc, err := auth.New(store, append([]auth.Option{auth.WithLogger(log)}, opts...)...)
	if err != nil {
		return nil, err
	}
	pk, err := passkey.New(svc, store, passkey.Config{
		RPID: u.Hostname(), RPName: "tensile-auth conformance", Origins: []string{origin}, Clone: passkey.RejectClones,
	})
	if err != nil {
		return nil, err
	}
	s := &server{log: log, svc: svc, pk: pk, users: map[string]auth.Principal{}, pending: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /attestation/options", s.attestationOptions)
	mux.HandleFunc("POST /attestation/result", s.attestationResult)
	mux.HandleFunc("POST /assertion/options", s.assertionOptions)
	mux.HandleFunc("POST /assertion/result", s.assertionResult)
	return mux, nil
}

type optionsRequest struct {
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
}

// attestationOptions begins a registration. The first passkey of a
// username creates the user and their session; later ones register through
// that session.
func (s *server) attestationOptions(w http.ResponseWriter, r *http.Request) {
	var in optionsRequest
	if !s.read(w, r, &in) {
		return
	}
	if in.Username == "" {
		s.failed(w, "username is required")
		return
	}
	info := passkey.User{Name: in.Username, DisplayName: in.DisplayName}
	s.mu.Lock()
	p, known := s.users[in.Username]
	s.mu.Unlock()
	var (
		opts []byte
		err  error
	)
	if known {
		p, err = s.refresh(r, in.Username, p)
		if err == nil {
			opts, err = s.pk.BeginRegistration(r.Context(), p, info)
		}
	} else {
		opts, err = s.pk.BeginFirstRegistration(r.Context(), auth.UserID("u-"+in.Username), info, bindingFor(in.Username))
	}
	if err != nil {
		s.reject(w, r, err)
		return
	}
	s.options(w, opts, in.Username)
}

func (s *server) attestationResult(w http.ResponseWriter, r *http.Request) {
	body, ok := s.body(w, r)
	if !ok {
		return
	}
	username, ok := s.take(body)
	if !ok {
		s.failed(w, "unknown challenge")
		return
	}
	s.mu.Lock()
	p, known := s.users[username]
	s.mu.Unlock()
	binding := bindingFor(username)
	if known {
		binding = string(p.Session)
	}
	_, proof, err := s.pk.FinishRegistration(r.Context(), binding, body)
	if err != nil {
		s.reject(w, r, err)
		return
	}
	if !known {
		_, p, err = s.svc.StartSession(r.Context(), proof.User, auth.StartOptions{Proofs: []auth.Proof{proof}})
		if err != nil {
			s.reject(w, r, err)
			return
		}
		s.mu.Lock()
		s.users[username] = p
		s.mu.Unlock()
	}
	s.ok(w)
}

// assertionOptions begins a sign-in: a step-up of the username's session,
// or a discoverable sign-in when the username is empty.
func (s *server) assertionOptions(w http.ResponseWriter, r *http.Request) {
	var in optionsRequest
	if !s.read(w, r, &in) {
		return
	}
	if in.Username == "" {
		opts, err := s.pk.BeginLogin(r.Context(), passkey.LoginOptions{})
		if err != nil {
			s.reject(w, r, err)
			return
		}
		s.options(w, opts, "")
		return
	}
	s.mu.Lock()
	p, known := s.users[in.Username]
	s.mu.Unlock()
	if !known {
		s.failed(w, "unknown user")
		return
	}
	opts, err := s.pk.BeginStepUp(r.Context(), p)
	if err != nil {
		s.reject(w, r, err)
		return
	}
	s.options(w, opts, in.Username)
}

func (s *server) assertionResult(w http.ResponseWriter, r *http.Request) {
	body, ok := s.body(w, r)
	if !ok {
		return
	}
	username, ok := s.take(body)
	if !ok {
		s.failed(w, "unknown challenge")
		return
	}
	var err error
	if username == "" {
		_, err = s.pk.FinishLogin(r.Context(), body)
	} else {
		s.mu.Lock()
		p := s.users[username]
		s.mu.Unlock()
		_, err = s.pk.FinishStepUp(r.Context(), p, body)
	}
	if err != nil {
		s.reject(w, r, err)
		return
	}
	s.ok(w)
}

// refresh steps the username's session up so it may register another
// passkey. The conformance tool has no way to step up, and the session
// stands in for a user who just signed in.
func (s *server) refresh(r *http.Request, username string, p auth.Principal) (auth.Principal, error) {
	_, np, err := s.svc.StartSession(r.Context(), p.User, auth.StartOptions{})
	if err != nil {
		return auth.Principal{}, err
	}
	if err := s.svc.Revoke(r.Context(), p.Session); err != nil {
		return auth.Principal{}, err
	}
	s.mu.Lock()
	s.users[username] = np
	s.mu.Unlock()
	return np, nil
}

func bindingFor(username string) string { return "fidoconformance:" + username }

// decodeBase64URL decodes WebAuthn's base64url, with or without padding.
func decodeBase64URL(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// options flattens the library's {"publicKey": {...}} options into the
// response shape the tool expects, and remembers whose challenge it is.
func (s *server) options(w http.ResponseWriter, opts []byte, username string) {
	var wrapped struct {
		PublicKey map[string]any `json:"publicKey"`
	}
	if err := json.Unmarshal(opts, &wrapped); err != nil || wrapped.PublicKey == nil {
		s.failed(w, "encoding options")
		return
	}
	challenge, ok := wrapped.PublicKey["challenge"].(string)
	if !ok {
		s.failed(w, "options have no challenge")
		return
	}
	s.mu.Lock()
	s.pending[challenge] = username
	s.mu.Unlock()
	out := wrapped.PublicKey
	out["status"], out["errorMessage"] = "ok", ""
	s.write(w, http.StatusOK, out)
}

// take returns the username for the challenge in a credential response,
// and forgets the challenge.
func (s *server) take(body []byte) (string, bool) {
	var cred struct {
		Response struct {
			ClientDataJSON string `json:"clientDataJSON"`
		} `json:"response"`
	}
	if err := json.Unmarshal(body, &cred); err != nil {
		return "", false
	}
	raw, err := decodeBase64URL(cred.Response.ClientDataJSON)
	if err != nil {
		return "", false
	}
	var cd struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(raw, &cd); err != nil {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	username, ok := s.pending[cd.Challenge]
	delete(s.pending, cd.Challenge)
	return username, ok
}

func (s *server) reject(w http.ResponseWriter, r *http.Request, err error) {
	s.log.InfoContext(r.Context(), "request rejected", slog.String("path", r.URL.Path),
		slog.String("error", err.Error()), slog.String("reason", string(auth.ReasonOf(err))))
	s.failed(w, "rejected: "+string(auth.ReasonOf(err)))
}

func (s *server) ok(w http.ResponseWriter) {
	s.write(w, http.StatusOK, map[string]string{"status": "ok", "errorMessage": ""})
}

func (s *server) failed(w http.ResponseWriter, msg string) {
	s.write(w, http.StatusBadRequest, map[string]string{"status": "failed", "errorMessage": msg})
}

func (s *server) write(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "encoding response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(b); err != nil {
		s.log.Debug("writing response failed", slog.String("error", err.Error()))
	}
}

func (s *server) body(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		s.failed(w, "request body too large")
		return nil, false
	}
	return bytes.TrimSpace(body), true
}

func (s *server) read(w http.ResponseWriter, r *http.Request, v any) bool {
	body, ok := s.body(w, r)
	if !ok {
		return false
	}
	if err := json.Unmarshal(body, v); err != nil {
		s.failed(w, "invalid JSON")
		return false
	}
	return true
}
