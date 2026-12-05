// Command mcpserver is an MCP server protected by mcpauth, with the
// tensile-auth OAuth provider that issues its tokens in the same binary.
//
// It serves a notes MCP server at /mcp with two tools, notes_list (scope
// notes:read) and notes_add (scope notes:write), a demo sign-in that
// signs in anyone by name, a consent page that shows everything the MCP
// specification asks for, a connections page that lists and revokes each
// connected client, and an audit page with every tool call.
//
// Claude Code connects with its client ID metadata document, which the
// default CIMD allowlist admits:
//
//	go run ./examples/mcpserver
//	claude mcp add --transport http notes http://localhost:8080/mcp
//
// With -own-login, the server plays an application that has its own
// login and session cookie: authhttp.Bridge turns its signed-in user into
// the session that the provider and the consent page use.
//
// To add an MCP server to an application that serves its routes with
// authhttp.Mux, register the MCP path on a parent http.ServeMux beside
// the Mux, as this server registers /mcp beside its other routes:
//
//	root := http.NewServeMux()
//	protector.Register(root, "/mcp", server, nil)
//	root.Handle("/", mux) // the application's authhttp.Mux
//
// Don't register /mcp on the Mux itself. The Mux authenticates every
// request first and refuses a token bound to the MCP resource with 401,
// unless authhttp.WithResource lists that resource, which also lets MCP
// tokens call the application's own routes.
//
// The sign-in is a demo. Don't deploy this server.
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"flag"
	"html/template"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/mcpauth"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/oauth"
)

// Scopes are the scopes every demo user holds, and the most an MCP
// client can get.
var Scopes = []string{"notes:read", "notes:write"}

// Config configures the server.
type Config struct {
	// Issuer is the server's URL, for example "http://localhost:8080".
	Issuer string
	// Clients are extra configured OAuth clients, for tests or for a
	// client that supports neither metadata documents nor registration.
	Clients []oauth.Client
	// CIMD configures client ID metadata documents; the zero value admits
	// Claude, Claude Code, and ChatGPT.
	CIMD oauth.CIMDConfig
	// Register turns on dynamic client registration, for Grok Build.
	Register bool
	// WebClient serves a browser MCP client at /client and registers it
	// as a public client.
	WebClient bool
	// OwnLogin replaces the library's sessions with the application's
	// own login and session cookie, bridged with authhttp.Bridge.
	OwnLogin bool
	Log      *slog.Logger
}

func main() {
	addr := flag.String("addr", "localhost:8080", "address to listen on")
	issuer := flag.String("issuer", "http://localhost:8080", "the server's public URL")
	register := flag.Bool("register", false, "turn on dynamic client registration (RFC 7591), for Grok Build")
	webClient := flag.Bool("client", true, "serve a browser MCP client at /client")
	ownLogin := flag.Bool("own-login", false, "sign in with the application's own login, bridged with authhttp.Bridge")
	flag.Parse()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	a, err := New(Config{Issuer: *issuer, Register: *register, WebClient: *webClient, OwnLogin: *ownLogin, Log: logger})
	if err != nil {
		log.Fatal(err)
	}
	logger.Info("serving", slog.String("issuer", *issuer), slog.String("mcp", *issuer+"/mcp"))
	srv := &http.Server{Addr: *addr, Handler: a, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

// App is the server. It is an http.Handler.
type App struct {
	http.Handler
	Service  *auth.Service
	Provider *oauth.Provider
	Resource string
	notes    *notes
	// logins is the application's own login, with OwnLogin.
	logins *appLogins
	log    *slog.Logger
}

// New returns the server.
func New(cfg Config) (*App, error) {
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	store := memstore.New()
	svc, err := auth.New(store, auth.WithLogger(cfg.Log))
	if err != nil {
		return nil, err
	}
	// A real server loads its signing key from a secret store.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	resource := strings.TrimSuffix(cfg.Issuer, "/") + "/mcp"
	if cfg.WebClient {
		cfg.Clients = append(slices.Clone(cfg.Clients), webClient(cfg.Issuer))
	}
	ocfg := oauth.Config{
		Issuer: cfg.Issuer, Clients: cfg.Clients, SigningKey: key, KeyID: "mcpserver-1",
		Interaction: cfg.Issuer + "/consent",
		Resources:   []oauth.Resource{{URI: resource, Name: "Notes", Scopes: Scopes}},
		CIMD:        cfg.CIMD,
	}
	if cfg.Register {
		ocfg.Registration = &oauth.RegistrationConfig{}
	}
	p, err := oauth.New(svc, store, store, ocfg)
	if err != nil {
		return nil, err
	}
	a := &App{Service: svc, Provider: p, Resource: resource, notes: &notes{byUser: map[auth.UserID][]string{}}, log: cfg.Log}
	protector, err := mcpauth.New(mcpauth.Options{
		Resource: resource, AuthorizationServers: []string{cfg.Issuer}, Verifier: mcpauth.Local(svc),
		ResourceName: "Notes", Scopes: []string{"notes:read"},
		ToolScopes: map[string][]string{"notes_list": nil, "notes_add": {"notes:write"}},
		OnToolCall: mcpauth.AuditTo(svc), Logger: cfg.Log,
	})
	if err != nil {
		return nil, err
	}
	session := authhttp.Middleware(svc, authhttp.WithLogger(cfg.Log))
	if cfg.OwnLogin {
		a.logins = &appLogins{byID: map[string]appLogin{}}
		if session, err = authhttp.Bridge(svc, authhttp.BridgeConfig{User: a.logins.user, Logger: cfg.Log}); err != nil {
			return nil, err
		}
	}
	mux := http.NewServeMux()
	p.Register(mux, session)
	issuerURL, err := url.Parse(cfg.Issuer)
	if err != nil {
		return nil, err
	}
	// The SDK refuses a non-loopback Host on a loopback listener, to stop
	// DNS rebinding. Behind a tunnel or a proxy the Host is the public
	// name, so the server checks for exactly that name instead.
	public := !isLoopback(issuerURL.Hostname())
	protector.Register(mux, "/mcp", a.mcpServer(), &mcp.StreamableHTTPOptions{Stateless: true, Logger: cfg.Log, DisableLocalhostProtection: public})
	mux.Handle("GET /{$}", session(http.HandlerFunc(a.home)))
	if cfg.OwnLogin {
		mux.HandleFunc("/login", a.ownLogin)
		mux.Handle("POST /logout", http.HandlerFunc(a.ownLogout))
	} else {
		mux.Handle("/login", session(http.HandlerFunc(a.login)))
	}
	mux.Handle("/consent", session(http.HandlerFunc(a.consent)))
	mux.Handle("GET /connections", session(http.HandlerFunc(a.connections)))
	mux.Handle("POST /connections/revoke", session(http.HandlerFunc(a.revoke)))
	mux.Handle("GET /audit", session(http.HandlerFunc(a.audit)))
	if cfg.WebClient {
		mux.HandleFunc("GET /client", clientPage)
		mux.HandleFunc("GET /client.js", clientScript)
	}
	a.Handler = clientKey(mux)
	if public {
		a.Handler = onlyHost(issuerURL.Host, a.Handler)
	}
	return a, nil
}

// notes is the demo's data: each user's notes, in memory.
type notes struct {
	mu     sync.Mutex
	byUser map[auth.UserID][]string
}

type addInput struct {
	Text string `json:"text" jsonschema:"the note to add"`
}

// mcpServer is the notes MCP server.
func (a *App) mcpServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "notes", Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "notes_list", Description: "List your notes."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
			tok, _ := mcpauth.TokenFrom(ctx) // the Protector always sets it
			a.notes.mu.Lock()
			list := slices.Clone(a.notes.byUser[tok.User])
			a.notes.mu.Unlock()
			text := "You have no notes."
			if len(list) > 0 {
				text = "- " + strings.Join(list, "\n- ")
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
		})
	mcp.AddTool(server, &mcp.Tool{Name: "notes_add", Description: "Add a note."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in addInput) (*mcp.CallToolResult, any, error) {
			tok, _ := mcpauth.TokenFrom(ctx) // the Protector always sets it
			text := strings.TrimSpace(in.Text)
			if text == "" || len(text) > 1000 {
				return nil, nil, errors.New("a note is 1 to 1,000 characters")
			}
			a.notes.mu.Lock()
			a.notes.byUser[tok.User] = append(a.notes.byUser[tok.User], text)
			a.notes.mu.Unlock()
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "Added."}}}, nil, nil
		})
	return server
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

// isLoopback reports whether host is localhost or a loopback address.
func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// onlyHost refuses requests for any host but the issuer's, which keeps
// the DNS rebinding protection that the SDK gives loopback servers.
func onlyHost(host string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Host, host) {
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// human returns the signed-in human session, if any.
func human(r *http.Request) (auth.Principal, bool) {
	p, ok := auth.FromContext(r.Context())
	return p, ok && p.Kind == auth.SessionHuman
}

func signIn(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
}

func (a *App) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' http: https:")
	w.Header().Set("X-Frame-Options", "DENY")
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		a.log.Error("rendering a page failed", slog.String("page", name), slog.String("error", err.Error()))
	}
}

func (a *App) fail(w http.ResponseWriter, what string, err error) {
	a.log.Error("request failed", slog.String("op", what), slog.String("error", err.Error()))
	http.Error(w, "something went wrong", http.StatusInternalServerError)
}

func (a *App) home(w http.ResponseWriter, r *http.Request) {
	p, ok := human(r)
	a.render(w, "home", map[string]any{"User": p.User, "SignedIn": ok, "Resource": a.Resource, "OwnLogin": a.logins != nil})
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

// consent shows an authorization request with every field the MCP
// specification asks a consent page to show, and finishes it.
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
		http.Redirect(w, r, to, http.StatusFound) //nolint:gosec // G710: the provider built it from a registered URI
	}
}

// connections lists the signed-in user's connected clients.
func (a *App) connections(w http.ResponseWriter, r *http.Request) {
	who, ok := human(r)
	if !ok {
		signIn(w, r)
		return
	}
	conns, err := a.Service.Connections(r.Context(), who.User)
	if err != nil {
		a.fail(w, "listing connections", err)
		return
	}
	a.render(w, "connections", map[string]any{"Connections": conns})
}

// revoke ends one connection.
func (a *App) revoke(w http.ResponseWriter, r *http.Request) {
	who, ok := human(r)
	if !ok {
		signIn(w, r)
		return
	}
	err := a.Service.RevokeConnection(r.Context(), who, auth.SessionID(r.PostFormValue("id")))
	switch {
	case errors.Is(err, auth.ErrNotFound):
		http.Error(w, "no such connection", http.StatusNotFound)
	case err != nil:
		a.fail(w, "revoking a connection", err)
	default:
		http.Redirect(w, r, "/connections", http.StatusSeeOther)
	}
}

// audit lists the signed-in user's consents and tool calls.
func (a *App) audit(w http.ResponseWriter, r *http.Request) {
	who, ok := human(r)
	if !ok {
		signIn(w, r)
		return
	}
	evs, err := a.Service.Events(r.Context(), auth.EventFilter{
		User:  who.User,
		Kinds: []auth.EventKind{auth.EventToolCalled, auth.EventOAuthConsented, auth.EventSessionRevoked},
	})
	if err != nil {
		a.fail(w, "reading the audit log", err)
		return
	}
	slices.Reverse(evs)
	a.render(w, "audit", map[string]any{"Events": evs})
}

var pages = template.Must(template.New("").Funcs(template.FuncMap{
	"ago": func(t time.Time) string { return time.Since(t).Round(time.Second).String() + " ago" },
}).Parse(`
{{define "top"}}<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Notes MCP server</title>
<style>body{font:16px system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem}
input,button{font:inherit;padding:.4rem .6rem}code{font-size:.95em}.warn{border-left:4px solid #c60;padding:.2rem .8rem}
dt{font-weight:600;margin-top:.6rem}table{border-collapse:collapse}td{padding:.3rem .6rem;border-top:1px solid #ddd}</style>
<p><a href="/">Home</a> · <a href="/client">Web client</a> · <a href="/connections">Connections</a> · <a href="/audit">Audit log</a></p>{{end}}

{{define "home"}}{{template "top"}}<h1>Notes MCP server</h1>
<p>The MCP endpoint is <code>{{.Resource}}</code>.</p>
{{if .SignedIn}}<p>Signed in as <b>{{.User}}</b>.</p>
{{if .OwnLogin}}<form method="post" action="/logout"><button type="submit">Sign out</button></form>{{end}}
{{else}}<p><a href="/login">Sign in</a></p>{{end}}{{end}}

{{define "login"}}{{template "top"}}<h1>Sign in</h1>
<p>This demo signs in anyone by name.</p>
{{if .OwnLogin}}<p>This is the application's own login, with its own session cookie. tensile-auth learns only who you are and when you signed in. Approving a connection needs a sign-in in the last 10 minutes.</p>{{end}}
<form method="post" action="/login"><input type="hidden" name="next" value="{{.Next}}">
<label>User name <input name="user" autofocus required></label>
<button type="submit">Sign in</button></form>{{end}}

{{define "consent"}}{{template "top"}}{{with .Request}}<h1>Connect {{.ClientName}}?</h1>
{{range .Warnings}}<p class="warn">{{.}}</p>{{end}}
<dl>
<dt>Application</dt><dd>{{.ClientName}} <small>(its own name for itself)</small></dd>
{{with .ClientHost}}<dt>Verified host</dt><dd><code>{{.}}</code></dd>{{end}}
<dt>Client ID</dt><dd><code>{{.Client}}</code> ({{.ClientKind}})</dd>
<dt>Sends the approval to</dt><dd><code>{{.RedirectHost}}</code></dd>
{{with .Resource}}<dt>For</dt><dd>{{$.Request.ResourceName}} <code>{{.}}</code></dd>{{end}}
<dt>Permissions</dt><dd>{{range .Scopes}}<code>{{.}}</code> {{end}}</dd>
</dl>
<form method="post"><input type="hidden" name="request" value="{{.ID}}">
<button name="decision" value="approve" id="approve">Allow</button>
<button name="decision" value="deny" id="deny">Deny</button></form>{{end}}{{end}}

{{define "connections"}}{{template "top"}}<h1>Connections</h1>
{{if not .Connections}}<p>No application is connected.</p>{{end}}
<table>{{range .Connections}}<tr><td><code>{{.Client}}</code><br><small>{{.Resource}} · {{range .Scopes}}{{.}} {{end}}</small></td>
<td>last used {{ago .LastUsedAt}}</td>
<td><form method="post" action="/connections/revoke"><input type="hidden" name="id" value="{{.ID}}">
<button type="submit">Revoke</button></form></td></tr>{{end}}</table>{{end}}

{{define "audit"}}{{template "top"}}<h1>Audit log</h1>
<table>{{range .Events}}<tr><td>{{.At.Format "15:04:05"}}</td><td>{{.Kind}}</td>
<td>{{with .Action}}<code>{{.}}</code>{{end}} {{with .Reason}}<b>{{.}}</b>{{end}}<br><small>{{.Factor}}</small></td></tr>{{end}}</table>{{end}}
`))
