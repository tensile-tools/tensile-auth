package server

import (
	"bytes"
	"encoding/json"
	"flag"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authroutes"
	"tensile.tools/auth/internal/token"
)

// v1Server is a built server with one app key, served in-process.
type v1Server struct {
	a   *app
	key string
	url string
}

func newV1Server(t *testing.T) *v1Server {
	t.Helper()
	return newV1ServerWith(t, nil)
}

// newV1ServerWith lets change adjust the deps before the server is built.
func newV1ServerWith(t *testing.T, change func(*deps)) *v1Server {
	t.Helper()
	return newV1ServerEnv(t, change)
}

// newV1ServerEnv also sets more environment variables.
func newV1ServerEnv(t *testing.T, change func(*deps), more ...string) *v1Server {
	t.Helper()
	return newV1ServerFiles(t, files{}, change, more...)
}

// newV1ServerFiles also reads files, such as a configuration file named
// by TENSILE_AUTH_CONFIG.
func newV1ServerFiles(t *testing.T, fs files, change func(*deps), more ...string) *v1Server {
	t.Helper()
	ctx := t.Context()
	dbURL := sqliteURL(t)
	cfg, err := loadConfig(Env{Environ: serveEnv(dbURL, more...), ReadFile: fs.read, Getuid: func() int { return 1 }}, nil, modeServe)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	d, closeDeps, err := openDeps(ctx, cfg, modeServe, Env{}, log, openOptions{migrate: "auto", wait: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeDeps)
	if change != nil {
		change(d)
	}
	a, err := build(cfg, modeServe, d, log)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := d.db.createAppKey(ctx, "test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.mux)
	t.Cleanup(srv.Close)
	return &v1Server{a: a, key: raw, url: srv.URL}
}

func (s *v1Server) call(t *testing.T, method, path, key string, body any) (status int, out []byte) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequestWithContext(t.Context(), method, s.url+path, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if key != "" {
		req.Header.Set(AppKeyHeader, key)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var buf2 bytes.Buffer
	if _, err := buf2.ReadFrom(res.Body); err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, buf2.Bytes()
}

func TestAppKeysLookLikeTokensAndOnlyLiveOnesWork(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	if !strings.HasPrefix(s.key, "tsx_") || len(s.key) != token.Len("ts") {
		t.Errorf("app key %q", s.key[:4])
	}
	// Change the key's last character to one it isn't, so the wrong key
	// never equals the real one.
	last := "0"
	if strings.HasSuffix(s.key, last) {
		last = "1"
	}
	for _, key := range []string{"", "tsx_nope", s.key[:len(s.key)-1] + last, strings.Replace(s.key, "tsx_", "tss_", 1)} {
		status, body := s.call(t, http.MethodGet, "/v1/meta", key, nil)
		if status != http.StatusUnauthorized || !strings.Contains(string(body), "app_key_invalid") {
			t.Errorf("key %.8q: %d %s", key, status, body)
		}
	}
	if status, body := s.call(t, http.MethodGet, "/v1/meta", s.key, nil); status != http.StatusOK || !strings.Contains(string(body), `"preset":"standard@1"`) {
		t.Errorf("meta: %d %s", status, body)
	}
	// Revoked keys stop at once.
	keys, err := s.a.deps.db.listAppKeys(t.Context())
	if err != nil || len(keys) != 1 {
		t.Fatal(err)
	}
	if err := s.a.deps.db.revokeAppKey(t.Context(), keys[0].id, time.Now()); err != nil {
		t.Fatal(err)
	}
	if status, _ := s.call(t, http.MethodGet, "/v1/meta", s.key, nil); status != http.StatusUnauthorized {
		t.Errorf("meta with a revoked key: %d", status)
	}
	// The document needs no key.
	if status, _ := s.call(t, http.MethodGet, "/v1/openapi.json", "", nil); status != http.StatusOK {
		t.Errorf("openapi: %d", status)
	}
}

type checkAnswer struct {
	Allowed   bool `json:"allowed"`
	Principal *struct {
		User string `json:"user"`
		Kind string `json:"kind"`
	} `json:"principal"`
	Problem *struct {
		Status int    `json:"status"`
		Code   string `json:"code"`
	} `json:"problem"`
	SetCookies []string `json:"set_cookies"`
}

func TestCheckAppliesTheMiddlewaresRules(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	ctx := t.Context()
	human, _, err := s.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	const app = "https://app.example.com"
	cookieReq := func(method, url, origin, site string) map[string]any {
		return map[string]any{
			"credential": map[string]string{"cookie": human.Reveal()},
			"request":    map[string]string{"method": method, "url": url, "origin": origin, "sec_fetch_site": site, "client_ip": "203.0.113.9"},
		}
	}
	withNeed := func(m, need map[string]any) map[string]any { m["need"] = need; return m }
	cases := []struct {
		name        string
		body        map[string]any
		wantAllowed bool
		wantCode    string
	}{
		{"cookie on the app's origin", cookieReq("GET", app+"/repos", "", ""), true, ""},
		{"same-origin POST", cookieReq("POST", app+"/repos", app, "same-origin"), true, ""},
		{"cross-site POST with the cookie", cookieReq("POST", app+"/repos", "https://evil.example", "cross-site"), false, "cross_origin"},
		{"a URL outside the origins", cookieReq("GET", "https://evil.example/repos", "", ""), false, "origin_not_allowed"},
		{"a need the session meets", withNeed(cookieReq("GET", app+"/repos", "", ""), map[string]any{"action": "repo.read", "human": true, "scopes": []string{"repo:read"}}), true, ""},
		{"a scope the session lacks", withNeed(cookieReq("GET", app+"/repos", "", ""), map[string]any{"action": "repo.admin", "scopes": []string{"repo:admin"}}), false, ""},
		{"no credential", map[string]any{"credential": map[string]string{}, "request": map[string]string{"url": app + "/"}}, false, "unauthenticated"},
		{"a wrong cookie", map[string]any{"credential": map[string]string{"cookie": "tss_nope"}, "request": map[string]string{"url": app + "/"}}, false, "unauthenticated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			status, body := s.call(t, http.MethodPost, "/v1/check", s.key, tc.body)
			if status != http.StatusOK {
				t.Fatalf("status %d: %s", status, body)
			}
			var got checkAnswer
			if err := json.Unmarshal(body, &got); err != nil {
				t.Fatal(err)
			}
			if got.Allowed != tc.wantAllowed {
				t.Fatalf("allowed %v: %s", got.Allowed, body)
			}
			if got.Allowed && (got.Principal == nil || got.Principal.User != "usr_ada" || got.Principal.Kind != "human") {
				t.Errorf("principal: %s", body)
			}
			if !got.Allowed && (got.Problem == nil || got.Problem.Status < 400 || (tc.wantCode != "" && got.Problem.Code != tc.wantCode)) {
				t.Errorf("problem: %s", body)
			}
		})
	}
	// The app key alone checks nothing.
	if status, _ := s.call(t, http.MethodPost, "/v1/check", "", cases[0].body); status != http.StatusUnauthorized {
		t.Errorf("check without the app key: %d", status)
	}
}

func TestCheckRefusesAgentTokensAsCookies(t *testing.T) {
	t.Parallel()
	s := newV1Server(t)
	ctx := t.Context()
	_, p, err := s.a.svc.StartSession(ctx, "usr_ada", auth.StartOptions{Scopes: []string{"repo:read"}})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := s.a.svc.CreateAgent(ctx, p, auth.AgentSpec{Name: "bot", Scopes: []string{"repo:read"}})
	if err != nil {
		t.Skipf("creating an agent: %v", err)
	}
	tok, _, err := s.a.svc.Delegate(ctx, p, auth.DelegateSpec{Agent: ag.ID, Scopes: []string{"repo:read"}})
	if err != nil {
		t.Skipf("delegating: %v", err)
	}
	for _, cred := range []map[string]string{{"cookie": tok.Reveal()}, {"authorization": "Bearer " + tok.Reveal()}} {
		_, body := s.call(t, http.MethodPost, "/v1/check", s.key, map[string]any{"credential": cred, "request": map[string]string{"url": "https://app.example.com/"}})
		var got checkAnswer
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		_, isCookie := cred["cookie"]
		if got.Allowed == isCookie {
			t.Errorf("agent token as %v: allowed %v: %s", cred, got.Allowed, body)
		}
	}
}

// TestV1DocumentMatchesTheRoutes is the drift test: every route is in the
// document and every path in the document is a route, and each response
// type's JSON fields match its schema.
func TestV1DocumentMatchesTheRoutes(t *testing.T) {
	t.Parallel()
	var doc struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]struct {
				Properties map[string]json.RawMessage `json:"properties"`
				Required   []string                   `json:"required"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(v1OpenAPI, &doc); err != nil {
		t.Fatal(err)
	}
	var routes, documented []string
	for _, r := range (&v1{}).routes() {
		method, path, _ := strings.Cut(r.pattern, " ")
		routes = append(routes, strings.ToLower(method)+" "+path)
	}
	for path, ops := range doc.Paths {
		for method := range ops {
			documented = append(documented, method+" "+path)
		}
	}
	sort.Strings(routes)
	sort.Strings(documented)
	if !slices.Equal(routes, documented) {
		t.Errorf("routes %v, document %v", routes, documented)
	}
	for schema, typ := range map[string]reflect.Type{
		"CheckResponse": reflect.TypeFor[checkResponse](), "Principal": reflect.TypeFor[principalJSON](),
		"CheckRequest": reflect.TypeFor[checkRequest](), "Need": reflect.TypeFor[needJSON](),
		"Agent": reflect.TypeFor[agentJSON](), "Delegated": reflect.TypeFor[delegatedJSON](),
		"ApprovalCreated": reflect.TypeFor[approvalOut](), "Session": reflect.TypeFor[sessionJSON](),
		"User": reflect.TypeFor[userJSON](), "Credential": reflect.TypeFor[credential](),
		"CreateAgentRequest": reflect.TypeFor[createAgentRequest](), "DelegateRequest": reflect.TypeFor[delegateRequest](),
		"RequestApprovalRequest": reflect.TypeFor[requestApprovalRequest](),
	} {
		s, ok := doc.Components.Schemas[schema]
		if !ok {
			t.Errorf("no schema %s", schema)
			continue
		}
		var fields, props []string
		for i := range typ.NumField() {
			name, opts, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			fields = append(fields, name)
			omit := strings.Contains(opts, "omitempty") || typ.Field(i).Type.Kind() == reflect.Pointer
			request := strings.HasSuffix(schema, "Request") || schema == "Need" || schema == "Credential"
			if !omit && !request && !slices.Contains(s.Required, name) {
				t.Errorf("%s.%s is always sent but not required", schema, name)
			}
		}
		for p := range s.Properties {
			props = append(props, p)
		}
		sort.Strings(fields)
		sort.Strings(props)
		if !slices.Equal(fields, props) {
			t.Errorf("%s: fields %v, schema %v", schema, fields, props)
		}
	}
}

var update = flag.Bool("update", false, "rewrite server/openapi.json from a fresh merge")

// TestMergedDocumentIsCurrent fails when server/openapi.json differs from
// a fresh merge of the /v1 and browser documents. go generate rewrites it.
func TestMergedDocumentIsCurrent(t *testing.T) {
	t.Parallel()
	fresh, err := mergeOpenAPI(openAPIParts()...)
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile("openapi.json", fresh, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !bytes.Equal(mergedOpenAPI, fresh) {
		t.Error("server/openapi.json is stale: run go generate ./server")
	}
	var doc openAPIDoc
	if err := json.Unmarshal(mergedOpenAPI, &doc); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/check", "/auth/passkey/sign-in/begin"} {
		if _, ok := doc.Paths[path]; !ok {
			t.Errorf("the merged document has no %s", path)
		}
	}
}

func TestMergeRefusesConflicts(t *testing.T) {
	t.Parallel()
	a := []byte(`{"paths":{"/x":{}},"components":{"schemas":{"P":{"type":"object"}}}}`)
	if _, err := mergeOpenAPI(a, a); err == nil {
		t.Error("merged one path twice")
	}
	b := []byte(`{"paths":{"/y":{}},"components":{"schemas":{"P":{"type":"string"}}}}`)
	if _, err := mergeOpenAPI(a, b); err == nil {
		t.Error("merged two definitions of one component")
	}
}

// TestEveryServedRouteIsDocumented checks the built server's Mux against
// the merged document, and that every route the server adds under /auth/
// is served.
func TestEveryServedRouteIsDocumented(t *testing.T) {
	t.Parallel()
	s := newV1ServerWith(t, testProvider(t))
	var merged, added openAPIDoc
	if err := json.Unmarshal(mergedOpenAPI, &merged); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(authOpenAPI, &added); err != nil {
		t.Fatal(err)
	}
	served := map[string]bool{}
	for _, r := range s.a.mux.Routes() {
		served[r.Pattern] = true
		method, path, ok := strings.Cut(r.Pattern, " ")
		// A subtree, such as /admin/, and the OAuth provider's endpoints
		// are documented by their packages: authadmin's document joins
		// the merge under /admin, and the provider publishes discovery.
		if !ok || strings.HasPrefix(path, "/login/") || strings.HasPrefix(path, "/.well-known/") {
			continue
		}
		if _, ok := merged.Paths[path][strings.ToLower(method)]; !ok {
			t.Errorf("%s isn't in server/openapi.json", r.Pattern)
		}
	}
	for path, ops := range added.Paths {
		for method := range ops {
			if !served[strings.ToUpper(method)+" "+path] {
				t.Errorf("%s %s is documented but not served", method, path)
			}
		}
	}
}

// TestProblemSchemasMatchTheLibrary checks that the documents describe
// problems as authhttp writes them: the Problem, Challenge,
// ChallengeApproval, and Purpose schemas have exactly the fields of the
// library's types, with every field that is always sent required, and
// every response that answers a Problem declares application/problem+json.
func TestProblemSchemasMatchTheLibrary(t *testing.T) {
	t.Parallel()
	types := map[string]reflect.Type{
		"Problem": reflect.TypeFor[auth.Problem](), "Challenge": reflect.TypeFor[auth.Challenge](),
		"ChallengeApproval": reflect.TypeFor[auth.ChallengeApproval](), "Purpose": reflect.TypeFor[auth.Purpose](),
	}
	for i, raw := range [][]byte{v1OpenAPI, authroutes.OpenAPI(), authOpenAPI} {
		var doc struct {
			Components struct {
				Schemas map[string]struct {
					Properties map[string]json.RawMessage `json:"properties"`
					Required   []string                   `json:"required"`
				} `json:"schemas"`
			} `json:"components"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		for name, typ := range types {
			s, ok := doc.Components.Schemas[name]
			if !ok {
				t.Errorf("document %d: no schema %s", i, name)
				continue
			}
			var fields, props []string
			for f := range typ.NumField() {
				tag, opts, _ := strings.Cut(typ.Field(f).Tag.Get("json"), ",")
				fields = append(fields, tag)
				if !strings.Contains(opts, "omitempty") && typ.Field(f).Type.Kind() != reflect.Pointer && !slices.Contains(s.Required, tag) {
					t.Errorf("document %d: %s.%s is always sent but not required", i, name, tag)
				}
			}
			for p := range s.Properties {
				props = append(props, p)
			}
			sort.Strings(fields)
			sort.Strings(props)
			if !slices.Equal(fields, props) {
				t.Errorf("document %d: %s has fields %v, schema %v", i, name, fields, props)
			}
		}
		// A Problem is never declared as plain JSON.
		if strings.Contains(strings.Join(strings.Fields(string(raw)), ""), `"application/json":{"schema":{"$ref":"#/components/schemas/Problem"}}`) {
			t.Errorf("document %d answers a Problem as application/json; declare application/problem+json", i)
		}
	}
}

// TestMergedOperationIDsAreUnique checks that no two operations in the
// merged document share an operationId, which generated clients need.
func TestMergedOperationIDsAreUnique(t *testing.T) {
	t.Parallel()
	var doc struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(mergedOpenAPI, &doc); err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for path, ops := range doc.Paths {
		for method, op := range ops {
			if op.OperationID == "" {
				continue
			}
			if prev, dup := seen[op.OperationID]; dup {
				t.Errorf("operationId %s is on %s and %s %s", op.OperationID, prev, method, path)
			}
			seen[op.OperationID] = method + " " + path
		}
	}
}
