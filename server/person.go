package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
)

// SubjectHeader carries the subject on GET routes that act for a person:
// base64url JSON in the shape of a check's credential.
const SubjectHeader = "Tensile-Subject"

var unauthenticatedSubject = auth.Problem{
	Status: http.StatusUnauthorized, Code: "unauthenticated", Title: "The subject's credential isn't valid",
	Fix: "Send the person's own live session cookie or bearer token as subject. A token bound to a key can't be a subject.",
}

// subject authenticates a person's credential, sent by the app's backend
// on a route that acts for that person, with the rules of
// authhttp.Middleware: a cookie holds only a human session token, and a
// bearer token may be any kind. A key-bound token has no proof for
// this call, so it never authenticates here.
func (v *v1) subject(ctx context.Context, c credential) (auth.Principal, bool) {
	if (c.Cookie == "") == (c.Authorization == "") || c.DPoP != "" {
		return auth.Principal{}, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.Origins[0]+"/", http.NoBody)
	if err != nil {
		return auth.Principal{}, false
	}
	req.RemoteAddr = "0.0.0.0:0"
	if c.Cookie != "" {
		req.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: c.Cookie, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	} else {
		req.Header.Set("Authorization", c.Authorization)
	}
	var p auth.Principal
	ok := false
	authhttp.Middleware(v.svc)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		p, ok = auth.FromContext(r.Context())
	})).ServeHTTP(httptest.NewRecorder(), req)
	return p, ok
}

// subjectFromHeader reads Tensile-Subject.
func subjectFromHeader(r *http.Request) (credential, bool) {
	var c credential
	b, err := base64.RawURLEncoding.DecodeString(r.Header.Get(SubjectHeader))
	if err != nil || len(b) == 0 {
		return c, false
	}
	return c, json.Unmarshal(b, &c) == nil
}

// decodeV1 reads a JSON body with no unknown fields, or writes 400.
func decodeV1(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxV1Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		authhttp.WriteProblem(w, r, auth.Problem{
			Status: http.StatusBadRequest, Code: "invalid_input",
			Title: "The request isn't valid JSON for this API", Fix: "Send the body that /v1/openapi.json describes.",
		})
		return false
	}
	return true
}

// asSubject authenticates the subject, or answers 401 unauthenticated.
func (v *v1) asSubject(w http.ResponseWriter, r *http.Request, c credential) (auth.Principal, bool) {
	p, ok := v.subject(r.Context(), c)
	if !ok {
		authhttp.WriteProblem(w, r, unauthenticatedSubject)
	}
	return p, ok
}

type createAgentRequest struct {
	Subject credential `json:"subject"`
	Name    string     `json:"name"`
	Scopes  []string   `json:"scopes"`
}

type agentJSON struct {
	ID        string    `json:"id"`
	Owner     string    `json:"owner"`
	Name      string    `json:"name"`
	Scopes    []string  `json:"scopes"`
	CreatedAt time.Time `json:"created_at"`
}

func agentOf(a *auth.Agent) agentJSON {
	return agentJSON{ID: string(a.ID), Owner: string(a.Owner), Name: a.Name, Scopes: nonNilStrings(a.Scopes), CreatedAt: a.CreatedAt}
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (v *v1) createAgent(w http.ResponseWriter, r *http.Request) {
	var in createAgentRequest
	if !decodeV1(w, r, &in) {
		return
	}
	p, ok := v.asSubject(w, r, in.Subject)
	if !ok {
		return
	}
	a, err := v.svc.CreateAgent(r.Context(), p, auth.AgentSpec{Name: in.Name, Scopes: in.Scopes})
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeV1(w, http.StatusCreated, agentOf(&a))
}

type delegateRequest struct {
	Subject       credential `json:"subject"`
	Name          string     `json:"name"`
	Scopes        []string   `json:"scopes"`
	TTLSeconds    int        `json:"ttl_seconds"`
	KeyThumbprint string     `json:"key_thumbprint"`
}

type delegatedJSON struct {
	Token     string    `json:"token"`
	Session   string    `json:"session"`
	Agent     string    `json:"agent"`
	Scopes    []string  `json:"scopes"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (v *v1) delegate(w http.ResponseWriter, r *http.Request) {
	var in delegateRequest
	if !decodeV1(w, r, &in) {
		return
	}
	p, ok := v.asSubject(w, r, in.Subject)
	if !ok {
		return
	}
	writeDelegated(w, r, v.svc, p, auth.AgentID(r.PathValue("id")), &in)
}

func writeDelegated(w http.ResponseWriter, r *http.Request, svc *auth.Service, p auth.Principal, agent auth.AgentID, in *delegateRequest) {
	tok, sp, err := svc.Delegate(r.Context(), p, auth.DelegateSpec{
		Name: in.Name, Agent: agent, Scopes: in.Scopes,
		TTL: time.Duration(in.TTLSeconds) * time.Second, KeyThumbprint: in.KeyThumbprint,
	})
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeV1(w, http.StatusCreated, delegatedJSON{
		Token: tok.Reveal(), Session: string(sp.Session), Agent: string(sp.Agent), Scopes: nonNilStrings(sp.Scopes), ExpiresAt: sp.ExpiresAt,
	})
}

type requestApprovalRequest struct {
	Subject credential  `json:"subject"`
	Action  auth.Action `json:"action"`
	Need    needJSON    `json:"need"`
}

type approvalOut struct {
	ID        string    `json:"id"`
	State     string    `json:"state"`
	ExpiresAt time.Time `json:"expires_at"`
	URL       string    `json:"url,omitempty"`
}

// requestApproval asks the subject's human to approve an action. The
// subject is the agent; asking again for the same pending action returns
// the same approval, as RequestApproval deduplicates.
func (v *v1) requestApproval(w http.ResponseWriter, r *http.Request) {
	var in requestApprovalRequest
	if !decodeV1(w, r, &in) {
		return
	}
	p, ok := v.asSubject(w, r, in.Subject)
	if !ok {
		return
	}
	a, err := v.svc.RequestApproval(r.Context(), p, in.Action, in.Need.need())
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeV1(w, http.StatusCreated, approvalOut{ID: a.ID, State: string(a.State), ExpiresAt: a.ExpiresAt, URL: a.URL})
}

type sessionJSON struct {
	ID         string        `json:"id"`
	Kind       string        `json:"kind"`
	Agent      *string       `json:"agent"`
	Parent     *string       `json:"parent"`
	Name       string        `json:"name,omitempty"`
	Device     string        `json:"device,omitempty"`
	Scopes     []string      `json:"scopes"`
	CreatedAt  time.Time     `json:"created_at"`
	LastSeenAt time.Time     `json:"last_seen_at"`
	ExpiresAt  time.Time     `json:"expires_at"`
	Children   []sessionJSON `json:"children"`
}

func treeOf(nodes []auth.SessionNode) []sessionJSON {
	out := make([]sessionJSON, 0, len(nodes))
	for i := range nodes {
		s := &nodes[i].Session
		j := sessionJSON{
			ID: string(s.ID), Kind: kindNames[s.Kind], Name: s.Name, Device: s.Device, Scopes: nonNilStrings(s.Scopes),
			CreatedAt: s.CreatedAt, LastSeenAt: s.LastSeenAt, ExpiresAt: s.ExpiresAt, Children: treeOf(nodes[i].Children),
		}
		if s.Agent != "" {
			a := string(s.Agent)
			j.Agent = &a
		}
		if s.Parent != "" {
			p := string(s.Parent)
			j.Parent = &p
		}
		out = append(out, j)
	}
	return out
}

func (v *v1) sessionTree(w http.ResponseWriter, r *http.Request) {
	c, ok := subjectFromHeader(r)
	if !ok {
		authhttp.WriteProblem(w, r, unauthenticatedSubject)
		return
	}
	p, ok := v.asSubject(w, r, c)
	if !ok {
		return
	}
	tree, err := v.svc.SessionTree(r.Context(), p.User)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeV1(w, http.StatusOK, map[string]any{"sessions": treeOf(tree)})
}

type userJSON struct {
	ID            string     `json:"id"`
	Email         *string    `json:"email"`
	EmailVerified bool       `json:"email_verified"`
	LiveSessions  int        `json:"live_sessions"`
	Agents        int        `json:"agents"`
	LastSeenAt    *time.Time `json:"last_seen_at"`
}

var userNotFound = auth.Problem{
	Status: http.StatusNotFound, Code: "not_found", Title: "No such user",
	Fix: "Send a user ID that the server returned, such as principal.user from /v1/check.",
}

// user answers what the server knows of a user. A user is unknown when it
// has no session, no agent, and no address.
func (v *v1) user(w http.ResponseWriter, r *http.Request) {
	id := auth.UserID(r.PathValue("id"))
	sum, err := v.svc.User(r.Context(), id)
	if errors.Is(err, auth.ErrInvalidInput) {
		authhttp.WriteProblem(w, r, userNotFound)
		return
	}
	if err != nil && !errors.Is(err, auth.ErrNotFound) {
		authhttp.Error(w, r, err)
		return
	}
	out := userJSON{ID: string(id), LiveSessions: sum.LiveSessions, Agents: sum.Agents}
	if !sum.LastSeenAt.IsZero() {
		out.LastSeenAt = &sum.LastSeenAt
	}
	rec, err := v.emails.EmailByUser(r.Context(), id)
	switch {
	case err == nil:
		out.Email, out.EmailVerified = &rec.Address, !rec.VerifiedAt.IsZero()
	case !errors.Is(err, auth.ErrNotFound):
		authhttp.Error(w, r, err)
		return
	}
	if out.Email == nil && sum.LastSeenAt.IsZero() && sum.Agents == 0 && sum.LiveSessions == 0 {
		authhttp.WriteProblem(w, r, userNotFound)
		return
	}
	writeV1(w, http.StatusOK, out)
}
