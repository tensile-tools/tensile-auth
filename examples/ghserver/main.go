// Command ghserver is a minimal GitHub-compatible server that the gh CLI
// can sign in to with "gh auth login --hostname". It shows how an
// application serves the oauth package: the device flow, the code flow,
// personal access tokens, and the parts of GitHub's API that gh calls
// during sign-in.
//
// gh only talks HTTPS on port 443, so the server needs a certificate that
// gh trusts. To try it on Linux with a self-signed certificate, run:
//
//	go run ./examples/ghserver -self-signed cert.pem
//	SSL_CERT_FILE=cert.pem GH_CONFIG_DIR=$(mktemp -d) gh auth login --hostname localhost --web
//
// Binding port 443 needs root or, on Linux, the CAP_NET_BIND_SERVICE
// capability. On macOS, gh ignores SSL_CERT_FILE, so run gh in a Linux
// container or trust the certificate in the keychain.
//
// The server signs anyone in by name on its demo sign-in page, without a
// password or passkey. It is a demo: a real application signs users in
// with the passkey package, as examples/passkeyapp does.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/oauth"
	"tensile.tools/auth/ratelimit"
)

// Scopes is what every demo user's session holds: the scopes gh asks for,
// and a few more for personal access tokens.
var Scopes = []string{"admin:public_key", "gist", "read:org", "repo", "user", "workflow"}

// AgentClientID is a public client that may exchange tokens for agent
// tokens.
const AgentClientID = "tensile-agent"

func main() {
	addr := flag.String("addr", ":443", "address to listen on")
	host := flag.String("host", "localhost", "host name that clients use; gh needs port 443")
	certFile := flag.String("cert", "", "TLS certificate file")
	keyFile := flag.String("key", "", "TLS key file")
	selfSigned := flag.String("self-signed", "", "generate a certificate for -host and write it to this file")
	conformance := flag.String("conformance", "",
		"register the OpenID conformance suite's two clients with this redirect URI")
	flag.Parse()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	cfg := Config{Issuer: "https://" + *host, Log: log}
	if *conformance != "" {
		cfg.Clients = ConformanceClients(*conformance)
	}
	if err := run(*addr, *certFile, *keyFile, *selfSigned, cfg); err != nil {
		log.Error("the server stopped", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

// ConformanceClients returns the two confidential clients that the OpenID
// conformance suite's static-client plans use, with test secrets. They
// are first-party, so the suite's prompt=none tests get codes without a
// consent page.
func ConformanceClients(redirect string) []oauth.Client {
	out := make([]oauth.Client, 0, 2)
	for _, n := range []string{"1", "2"} {
		out = append(out, oauth.Client{
			ID: "conformance-" + n, Name: "OpenID conformance suite " + n,
			SecretHashes: [][32]byte{oauth.HashSecret("conformance-secret-" + n)},
			RedirectURIs: []string{redirect}, Refresh: true, FirstParty: true,
			Grants: []oauth.GrantType{oauth.GrantAuthorizationCode, oauth.GrantRefreshToken},
		})
	}
	return out
}

func run(addr, certFile, keyFile, selfSigned string, cfg Config) error {
	log := cfg.Log
	host := strings.TrimPrefix(cfg.Issuer, "https://")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	switch {
	case selfSigned != "":
		cert, pemBytes, err := SelfSigned(host)
		if err != nil {
			return err
		}
		if err := os.WriteFile(selfSigned, pemBytes, 0o600); err != nil {
			return err
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
		log.Info("wrote a self-signed certificate; point SSL_CERT_FILE at it", slog.String("file", selfSigned))
	case certFile != "" && keyFile != "":
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return err
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	default:
		return errors.New("set -cert and -key, or -self-signed")
	}
	a, err := New(cfg)
	if err != nil {
		return err
	}
	go a.Service.Run(ctx)
	srv := &http.Server{Addr: addr, Handler: a, TLSConfig: tlsCfg, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			log.Error("shutting down failed", slog.String("error", err.Error()))
		}
	}()
	log.Info("serving", slog.String("addr", addr), slog.String("issuer", "https://"+host))
	if err := srv.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Config configures the server.
type Config struct {
	// Issuer is the server's URL, such as https://localhost.
	Issuer string
	// Clients are added to gh's and the agent client.
	Clients []oauth.Client
	// Limits overrides the limiter's rules; the zero value means 60
	// attempts per minute for each client and action.
	Limits *ratelimit.Rules
	Log    *slog.Logger
	// Options are passed to auth.New.
	Options []auth.Option
}

// App is the server. It is an http.Handler.
type App struct {
	http.Handler
	Service  *auth.Service
	Provider *oauth.Provider
	Store    *memstore.Store
	log      *slog.Logger
}

// New returns the server.
func New(cfg Config) (*App, error) {
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	store := memstore.New()
	rules := ratelimit.Rules{Default: ratelimit.Rule{PerClient: ratelimit.PerMinute(60), PerUser: ratelimit.PerMinute(60)}}
	if cfg.Limits != nil {
		rules = *cfg.Limits
	}
	lim, err := ratelimit.New(ratelimit.NewMemory(), rules)
	if err != nil {
		return nil, err
	}
	opts := append([]auth.Option{auth.WithLogger(cfg.Log), auth.WithLimiter(lim)}, cfg.Options...)
	svc, err := auth.New(store, opts...)
	if err != nil {
		return nil, err
	}
	// A real server loads its signing key from a secret store, so ID
	// tokens stay valid across restarts.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	clients := append([]oauth.Client{
		oauth.GitHubCLI(),
		{ID: AgentClientID, Name: "tensile-auth agent", Grants: []oauth.GrantType{oauth.GrantTokenExchange}},
	}, cfg.Clients...)
	p, err := oauth.New(svc, store, store, oauth.Config{
		Issuer: cfg.Issuer, Clients: clients, SigningKey: key, KeyID: "ghserver-1",
		Interaction: cfg.Issuer + "/login/oauth/consent",
		Claims: func(_ context.Context, u auth.UserID, scopes []string) (map[string]any, error) {
			claims := map[string]any{}
			if slices.Contains(scopes, oauth.ScopeProfile) {
				// A demo profile: a real server reads these from its users.
				claims["name"] = string(u)
				claims["preferred_username"] = string(u)
				claims["given_name"] = string(u)
				claims["family_name"] = "Example"
				claims["middle_name"] = "Q"
				claims["nickname"] = string(u)
				claims["profile"] = cfg.Issuer + "/" + string(u)
				claims["picture"] = cfg.Issuer + "/" + string(u) + ".png"
				claims["website"] = cfg.Issuer
				claims["gender"] = "unspecified"
				claims["birthdate"] = "1990-01-01"
				claims["zoneinfo"] = "Etc/UTC"
				claims["locale"] = "en"
				claims["updated_at"] = 1_700_000_000
			}
			if slices.Contains(scopes, oauth.ScopeEmail) {
				claims["email"] = string(u) + "@example.com"
				claims["email_verified"] = false
			}
			return claims, nil
		},
	})
	if err != nil {
		return nil, err
	}
	a := &App{Service: svc, Provider: p, Store: store, log: cfg.Log}
	session := authhttp.Middleware(svc, authhttp.WithScopesHeader(), authhttp.WithBasicPassword(),
		authhttp.WithLogger(cfg.Log))
	mux := http.NewServeMux()
	p.Register(mux, session)
	mux.Handle("GET /{$}", session(http.HandlerFunc(a.home)))
	mux.Handle("/login", session(http.HandlerFunc(a.login)))
	mux.Handle(oauth.DefaultDevicePage, session(http.HandlerFunc(a.device)))
	mux.Handle("/login/oauth/consent", session(http.HandlerFunc(a.consent)))
	mux.Handle("/settings/tokens", session(http.HandlerFunc(a.tokens)))
	api := func(h http.HandlerFunc) http.Handler { return session(authhttp.Require(h)) }
	mux.Handle("GET /api/v3/{$}", api(a.apiRoot))
	mux.Handle("GET /api/v3/user", api(a.apiUser))
	mux.HandleFunc("GET /api/v3/meta", a.apiMeta)
	mux.Handle("POST /api/graphql", api(a.graphql))
	a.Handler = clientKey(mux)
	return a, nil
}

// clientKey tells the limiter and the audit log which client sent the
// request. Behind a proxy, use the address the proxy reports instead.
func clientKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		next.ServeHTTP(w, r.WithContext(auth.WithClient(r.Context(), host)))
	})
}

// human returns the signed-in human session, if any.
func human(r *http.Request) (auth.Principal, bool) {
	p, ok := auth.FromContext(r.Context())
	return p, ok && p.Kind == auth.SessionHuman
}

// signIn sends the browser to the sign-in page, and back to this page
// afterwards.
func signIn(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
}

func (a *App) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		a.log.Error("rendering a page failed", slog.String("page", name), slog.String("error", err.Error()))
	}
}

func (a *App) home(w http.ResponseWriter, r *http.Request) {
	p, ok := human(r)
	a.render(w, "home", map[string]any{"User": p.User, "SignedIn": ok})
}

// login is the demo sign-in: it signs anyone in by name.
func (a *App) login(w http.ResponseWriter, r *http.Request) {
	next := localPath(r.FormValue("next"))
	if r.Method != http.MethodPost {
		a.render(w, "login", map[string]any{"Next": next})
		return
	}
	user := strings.TrimSpace(r.PostFormValue("user"))
	if user == "" || len(user) > 39 || strings.ContainsAny(user, " /\\") {
		http.Error(w, "choose a user name of 1 to 39 characters without spaces or slashes", http.StatusBadRequest)
		return
	}
	tok, p, err := a.Service.StartSession(r.Context(), auth.UserID(user), auth.StartOptions{Scopes: Scopes})
	if err != nil {
		a.fail(w, "starting a session", err)
		return
	}
	authhttp.SetCookie(w, tok, p.ExpiresAt)
	http.Redirect(w, r, next, http.StatusSeeOther) //nolint:gosec // G710: localPath allows only local paths
}

// localPath returns next if it is a path on this server, and "/"
// otherwise, so the sign-in page can't redirect elsewhere. It uses
// authhttp.SafeReturnTo, which also refuses tabs, newlines, and
// backslashes: browsers drop or rewrite them, so "/\t/evil.example"
// would otherwise reach another host.
func localPath(next string) string {
	if p, ok := authhttp.SafeReturnTo(next); ok {
		return p
	}
	return "/"
}

// device is the page where users enter the code that gh shows.
func (a *App) device(w http.ResponseWriter, r *http.Request) {
	who, ok := human(r)
	if !ok {
		signIn(w, r)
		return
	}
	code := r.FormValue("user_code")
	if r.Method != http.MethodPost || code == "" {
		a.render(w, "device", map[string]any{"Code": code})
		return
	}
	ctx := r.Context()
	var err error
	switch r.PostFormValue("decision") {
	case "approve":
		err = a.Provider.ApproveDevice(ctx, who, code)
	case "deny":
		err = a.Provider.DenyDevice(ctx, who, code)
	default:
		req, lookupErr := a.Provider.DeviceRequest(ctx, who, code)
		if lookupErr == nil {
			a.render(w, "device-confirm", map[string]any{"Code": code, "Request": req})
			return
		}
		err = lookupErr
	}
	switch {
	case errors.Is(err, auth.ErrStepUpRequired):
		signIn(w, r)
	case errors.Is(err, auth.ErrFactorRejected), errors.Is(err, auth.ErrThrottled):
		a.render(w, "device", map[string]any{"Code": code, "Error": "That code isn't valid. Check it and try again."})
	case err != nil:
		a.fail(w, "deciding a device request", err)
	default:
		a.render(w, "done", map[string]any{"Approved": r.PostFormValue("decision") == "approve"})
	}
}

// consent asks the user to approve an application's authorization request.
func (a *App) consent(w http.ResponseWriter, r *http.Request) {
	who, ok := human(r)
	if !ok {
		signIn(w, r)
		return
	}
	ctx := r.Context()
	id := r.FormValue("request")
	req, err := a.Provider.Authorization(ctx, id)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		http.Error(w, "this request expired; start again from the application", http.StatusNotFound)
		return
	case err != nil:
		a.fail(w, "reading an authorization request", err)
		return
	case req.LoginRequired(who, a.Service.Runtime().Now()):
		signIn(w, r)
		return
	}
	if r.Method != http.MethodPost {
		a.render(w, "consent", map[string]any{"Request": req})
		return
	}
	var to string
	if r.PostFormValue("decision") == "approve" {
		to, err = a.Provider.Approve(ctx, who, id)
	} else {
		to, err = a.Provider.Deny(ctx, id)
	}
	switch {
	case errors.Is(err, oauth.ErrLoginRequired), errors.Is(err, auth.ErrStepUpRequired):
		signIn(w, r)
	case err != nil:
		a.fail(w, "finishing an authorization request", err)
	default:
		// to is a redirect URI registered for the client.
		http.Redirect(w, r, to, http.StatusFound) //nolint:gosec // G710: the provider built it
	}
}

// tokens lists and creates personal access tokens.
func (a *App) tokens(w http.ResponseWriter, r *http.Request) {
	who, ok := human(r)
	if !ok {
		signIn(w, r)
		return
	}
	ctx := r.Context()
	data := map[string]any{"Scopes": Scopes}
	if r.Method == http.MethodPost {
		ttl := 30 * 24 * time.Hour
		tok, _, err := a.Service.CreatePAT(ctx, who, auth.PATSpec{
			Name: r.PostFormValue("name"), Scopes: r.PostForm["scope"], TTL: ttl,
		})
		switch {
		case errors.Is(err, auth.ErrStepUpRequired):
			signIn(w, r)
			return
		case errors.Is(err, auth.ErrInvalidInput), errors.Is(err, auth.ErrScopeExceeded):
			data["Error"] = "Give the token a name, and only scopes you hold."
		case err != nil:
			a.fail(w, "creating a token", err)
			return
		default:
			data["New"] = tok.Reveal()
		}
	}
	list, err := a.Service.Sessions(ctx, who.User)
	if err != nil {
		a.fail(w, "listing tokens", err)
		return
	}
	list = slices.DeleteFunc(list, func(s auth.SessionInfo) bool {
		return !s.RevokedAt.IsZero() || (s.Kind != auth.SessionPAT && s.Kind != auth.SessionOAuth)
	})
	data["Tokens"] = list
	a.render(w, "tokens", data)
}

func (a *App) fail(w http.ResponseWriter, what string, err error) {
	a.log.Error("request failed", slog.String("op", what), slog.String("error", err.Error()))
	http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return // the client left
	}
}

// apiRoot is GET /api/v3/, which gh calls to read X-OAuth-Scopes.
func (a *App) apiRoot(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]string{"current_user_url": a.url("/api/v3/user")})
}

// apiMeta is GET /api/v3/meta, which gh 2.108 and later reads before it
// signs in. It needs no sign-in. Below version 3.23.0, gh doesn't ask for
// expiring credentials, which this server doesn't offer.
func (*App) apiMeta(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]string{"installed_version": "3.22.0"})
}

func (a *App) url(path string) string {
	u, err := url.Parse(a.Provider.Issuer())
	if err != nil {
		return path
	}
	u.Path = path
	return u.String()
}

// apiUser is GET /api/v3/user.
func (*App) apiUser(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	writeJSON(w, map[string]any{"login": p.User, "id": 1, "name": p.User, "type": "User", "site_admin": false})
}

// graphql answers the one query gh sends during sign-in:
// query UserCurrent{viewer{login}}.
func (*App) graphql(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Query string `json:"query"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&q); err != nil ||
		!strings.Contains(q.Query, "viewer") {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]any{"errors": []map[string]string{{"message": "only viewer { login } is supported"}}})
		return
	}
	p, _ := auth.FromContext(r.Context())
	writeJSON(w, map[string]any{"data": map[string]any{"viewer": map[string]any{"login": p.User}}})
}

// SelfSigned returns a TLS certificate for host, valid for a day, and its
// PEM encoding for SSL_CERT_FILE.
func SelfSigned(host string) (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true, BasicConstraintsValid: true,
		DNSNames:    []string{host},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("creating a certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

var pages = template.Must(template.New("").Parse(`
{{define "top"}}<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Tensile example</title>
<style>body{font:16px system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem}
input,button{font:inherit;padding:.4rem .6rem}code{font-size:1.1em}.err{color:#b00}</style>{{end}}

{{define "home"}}{{template "top"}}<h1>Tensile example</h1>
{{if .SignedIn}}<p>Signed in as <b>{{.User}}</b>.</p><p><a href="/settings/tokens">Personal access tokens</a></p>
{{else}}<p><a href="/login">Sign in</a></p>{{end}}{{end}}

{{define "login"}}{{template "top"}}<h1>Sign in</h1>
<p>This demo signs in anyone by name.</p>
<form method="post" action="/login"><input type="hidden" name="next" value="{{.Next}}">
<label>User name <input name="user" id="user" autofocus required></label>
<button type="submit" id="sign-in">Sign in</button></form>{{end}}

{{define "device"}}{{template "top"}}<h1>Connect a device</h1>
{{with .Error}}<p class="err">{{.}}</p>{{end}}
<form method="post"><label>Code <input name="user_code" value="{{.Code}}" placeholder="XXXX-XXXX" autofocus required></label>
<button type="submit">Continue</button></form>{{end}}

{{define "device-confirm"}}{{template "top"}}<h1>Connect {{.Request.ClientName}}?</h1>
<p><b>{{.Request.ClientName}}</b> asked at {{.Request.CreatedAt.Format "15:04:05 MST"}}{{with .Request.Requester}} from {{.}}{{end}}
for: {{range .Request.Scopes}}<code>{{.}}</code> {{end}}</p>
<p>Approve only if you started this on your own device.</p>
<form method="post"><input type="hidden" name="user_code" value="{{.Code}}">
<button name="decision" value="approve" id="approve">Approve</button>
<button name="decision" value="deny">Deny</button></form>{{end}}

{{define "consent"}}{{template "top"}}<h1>Allow {{.Request.ClientName}}?</h1>
<p>It asks for: {{range .Request.Scopes}}<code>{{.}}</code> {{end}}</p>
<form method="post"><input type="hidden" name="request" value="{{.Request.ID}}">
<button name="decision" value="approve" id="approve">Allow</button>
<button name="decision" value="deny" id="deny">Deny</button></form>{{end}}

{{define "done"}}{{template "top"}}<h1>{{if .Approved}}Device connected{{else}}Request denied{{end}}</h1>
<p>You can close this page.</p>{{end}}

{{define "tokens"}}{{template "top"}}<h1>Personal access tokens</h1>
{{with .New}}<p>Copy your new token now. You won't see it again.</p><p><code>{{.}}</code></p>{{end}}
{{with .Error}}<p class="err">{{.}}</p>{{end}}
<ul>{{range .Tokens}}<li>{{if .Name}}{{.Name}}{{else}}OAuth: {{.Client}}{{end}} — {{range .Scopes}}<code>{{.}}</code> {{end}}
expires {{.ExpiresAt.Format "2006-01-02"}}</li>{{end}}</ul>
<form method="post"><p><label>Name <input name="name" required></label></p>
<p>{{range .Scopes}}<label><input type="checkbox" name="scope" value="{{.}}"> {{.}}</label> {{end}}</p>
<button type="submit">Create token</button></form>{{end}}
`))
