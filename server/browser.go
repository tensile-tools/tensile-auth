package server

import (
	"net/http"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
)

// browserRoute is a route the server adds under /auth/ for the signed-in
// person, for the Mux and the drift test.
type browserRoute struct {
	pattern string
	action  string
	handler func(http.ResponseWriter, *http.Request, auth.Principal)
}

// browser serves the routes for a person's agents, tokens, and claims,
// which the app's settings pages call through its proxy.
type browser struct{ svc *auth.Service }

func (b *browser) routes() []browserRoute {
	return []browserRoute{
		{"GET /auth/agents/tree", "auth.agents.tree", b.tree},
		{"POST /auth/agents", "auth.agents.create", b.createAgent},
		{"POST /auth/agents/{id}/delegate", "auth.agents.delegate", b.delegate},
		{"POST /auth/agents/{id}/revoke", "auth.agents.revoke", b.revokeAgent},
		{"POST /auth/tokens", "auth.tokens.create", b.createPAT},
		{"POST /auth/claims/peek", "auth.claims.peek", b.peekClaim},
		{"POST /auth/claims/claim", "auth.claims.claim", b.claim},
	}
}

// mountBrowser registers each route for a signed-in person: a human
// session, as authroutes' account routes require. The service applies
// its own, stricter needs inside each call.
func mountBrowser(mux *authhttp.Mux, svc *auth.Service) {
	mountPersonRoutes(mux, (&browser{svc: svc}).routes())
}

// mountPersonRoutes registers routes that need a signed-in person: a
// human session at AssuranceRecovering or stronger.
func mountPersonRoutes(mux *authhttp.Mux, routes []browserRoute) {
	for _, r := range routes {
		h := r.handler
		mux.HandleFunc(r.pattern, authhttp.Need(auth.Need{Action: r.action, Assurance: auth.AssuranceRecovering, Human: true}),
			func(w http.ResponseWriter, req *http.Request) {
				p, ok := auth.FromContext(req.Context())
				if !ok {
					authhttp.Error(w, req, auth.ErrUnauthenticated)
					return
				}
				h(w, req, p)
			})
	}
}

func (b *browser) tree(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	tree, err := b.svc.SessionTree(r.Context(), p.User)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeV1(w, http.StatusOK, map[string]any{"sessions": treeOf(tree)})
}

func (b *browser) createAgent(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	var in struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	if !decodeV1(w, r, &in) {
		return
	}
	a, err := b.svc.CreateAgent(r.Context(), p, auth.AgentSpec{Name: in.Name, Scopes: in.Scopes})
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeV1(w, http.StatusCreated, agentOf(&a))
}

func (b *browser) delegate(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	var in delegateRequest
	if !decodeV1(w, r, &in) {
		return
	}
	if in.Subject != (credential{}) {
		authhttp.WriteProblem(w, r, auth.Problem{Status: http.StatusBadRequest, Code: "invalid_input", Title: "subject isn't a field of this route", Fix: "Leave subject out: the cookie names the person."})
		return
	}
	writeDelegated(w, r, b.svc, p, auth.AgentID(r.PathValue("id")), &in)
}

func (b *browser) revokeAgent(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	if err := b.svc.RevokeOwnAgent(r.Context(), p, auth.AgentID(r.PathValue("id"))); err != nil {
		authhttp.Error(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (b *browser) createPAT(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	var in struct {
		Name       string   `json:"name"`
		Scopes     []string `json:"scopes"`
		TTLSeconds int      `json:"ttl_seconds"`
	}
	if !decodeV1(w, r, &in) {
		return
	}
	tok, info, err := b.svc.CreatePAT(r.Context(), p, auth.PATSpec{Name: in.Name, Scopes: in.Scopes, TTL: time.Duration(in.TTLSeconds) * time.Second})
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeV1(w, http.StatusCreated, map[string]any{
		"token": tok.Reveal(), "session": info.ID, "name": info.Name, "scopes": nonNilStrings(info.Scopes), "expires_at": info.ExpiresAt,
	})
}

func (b *browser) peekClaim(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	var in struct {
		Code string `json:"code"`
	}
	if !decodeV1(w, r, &in) {
		return
	}
	pv, err := b.svc.PeekClaim(r.Context(), p, in.Code)
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeV1(w, http.StatusOK, map[string]any{
		"agent": map[string]any{
			"name": pv.Agent.Name, "claimed_type": pv.Agent.ClaimedType, "type_verified": pv.Agent.TypeVerified,
			"created_at": pv.Agent.CreatedAt, "claim_by": pv.Agent.ClaimBy,
		},
		"words": pv.Words,
	})
}

func (b *browser) claim(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	var in struct {
		Code          string   `json:"code"`
		Scopes        []string `json:"scopes"`
		TTLSeconds    int      `json:"ttl_seconds"`
		KeyThumbprint string   `json:"key_thumbprint"`
	}
	if !decodeV1(w, r, &in) {
		return
	}
	a, err := b.svc.ClaimAgent(r.Context(), p, in.Code, auth.ClaimSpec{
		Scopes: in.Scopes, TTL: time.Duration(in.TTLSeconds) * time.Second, KeyThumbprint: in.KeyThumbprint,
	})
	if err != nil {
		authhttp.Error(w, r, err)
		return
	}
	writeV1(w, http.StatusOK, agentOf(&a))
}
