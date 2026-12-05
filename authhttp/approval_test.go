package authhttp_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authhttp"
	"tensile.tools/auth/memstore"
)

func TestApprovableTurnsARefusalIntoAnApproval(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc, err := auth.New(memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	_, human, err := svc.StartSession(ctx, "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "bot"})
	if err != nil {
		t.Fatal(err)
	}
	agentTok, _, err := svc.Delegate(ctx, human, auth.DelegateSpec{Agent: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	runs := 0
	mux := http.NewServeMux()
	describe := func(r *http.Request) auth.Action {
		return auth.Action{Kind: "repo.delete", Resource: r.PathValue("id"), Summary: "Delete the repository " + r.PathValue("id")}
	}
	mux.Handle("DELETE /repos/{id}", authhttp.Approvable(auth.Need{Human: true, Assurance: auth.AssuranceSingle}, describe)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { runs++; w.WriteHeader(http.StatusNoContent) })))
	h := authhttp.Middleware(svc, authhttp.WithApprovalURL("/approve/"))(mux)
	call := func(path, approval string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, http.MethodDelete, "https://tensile.example"+path, http.NoBody)
		r.Header.Set("Authorization", "Bearer "+agentTok.Reveal())
		if approval != "" {
			r.Header.Set(authhttp.ApprovalHeader, approval)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	w := call("/repos/api", "")
	p := decodeProblem(t, w)
	if w.Code != http.StatusForbidden || p.Code != auth.CodeHumanRequired || p.Challenge == nil || p.Challenge.Approval == nil ||
		p.Challenge.Approval.URL != "/approve/"+p.Challenge.Approval.ID || p.Challenge.Approval.ExpiresInSeconds != 300 {
		t.Fatalf("agent without approval: %d %+v", w.Code, p.Challenge)
	}
	id := p.Challenge.Approval.ID
	if w = call("/repos/api", id); decodeProblem(t, w).Code != "approval_pending" {
		t.Fatalf("retry before approval: %s", w.Body)
	}
	view, err := svc.Approval(ctx, human, id)
	if err != nil {
		t.Fatal(err)
	}
	proof := auth.Proof{
		User: "alice", Method: auth.MethodPasskey, Factor: "cred", At: svc.Runtime().Now(), UserVerified: true,
		Receipt: &auth.Receipt{Approval: id, Digest: view.Digest},
	}
	if err = svc.Approve(ctx, human, id, proof); err != nil {
		t.Fatal(err)
	}
	// An approval for /repos/api can't delete /repos/web.
	if w = call("/repos/web", id); w.Code != http.StatusForbidden || runs != 0 {
		t.Fatalf("approval used for another repository: %d, runs %d", w.Code, runs)
	}
	w = call("/repos/api", "")
	id = decodeProblem(t, w).Challenge.Approval.ID
	view, err = svc.Approval(ctx, human, id)
	if err != nil {
		t.Fatal(err)
	}
	proof.Receipt = &auth.Receipt{Approval: id, Digest: view.Digest}
	if err = svc.Approve(ctx, human, id, proof); err != nil {
		t.Fatal(err)
	}
	if w = call("/repos/api", id); w.Code != http.StatusNoContent || runs != 1 {
		t.Fatalf("retry with the approval: %d, runs %d", w.Code, runs)
	}
	if w = call("/repos/api", id); w.Code == http.StatusNoContent || runs != 1 {
		t.Fatalf("second retry with a spent approval: %d, runs %d", w.Code, runs)
	}
}

// TestApprovableWorksWithNeeds checks that Approvable offers an approval
// when WithNeeds marks the route's action Human, and still refuses an
// agent that lacks the floor's scope.
func TestApprovableWorksWithNeeds(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	floor := auth.Need{Action: "repo.delete", Human: true, Scopes: []string{"repo"}}
	svc, err := auth.New(memstore.New(), auth.WithNeeds(floor))
	if err != nil {
		t.Fatal(err)
	}
	_, human, err := svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := svc.CreateAgent(ctx, human, auth.AgentSpec{Name: "bot", Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	scoped, _, err := svc.Delegate(ctx, human, auth.DelegateSpec{Agent: a.ID, Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	bare, _, err := svc.Delegate(ctx, human, auth.DelegateSpec{Agent: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	describe := func(r *http.Request) auth.Action {
		return auth.Action{Kind: "repo.delete", Resource: r.PathValue("id"), Summary: "Delete " + r.PathValue("id")}
	}
	mux := http.NewServeMux()
	// The route's own need is weaker than the floor.
	mux.Handle("DELETE /repos/{id}", authhttp.Approvable(auth.Need{Action: "repo.delete"}, describe)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })))
	h := authhttp.Middleware(svc)(mux)
	call := func(tok auth.Token) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, http.MethodDelete, "https://tensile.example/repos/api", http.NoBody)
		r.Header.Set("Authorization", "Bearer "+tok.Reveal())
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := call(scoped)
	if p := decodeProblem(t, w); p.Code != auth.CodeHumanRequired || p.Challenge == nil || p.Challenge.Approval == nil {
		t.Fatalf("scoped agent under a Human floor: %d %s", w.Code, w.Body)
	}
	w = call(bare)
	if p := decodeProblem(t, w); p.Code != auth.CodeScopeMissing || (p.Challenge != nil && p.Challenge.Approval != nil) {
		t.Fatalf("agent without the floor's scope: %d %s", w.Code, w.Body)
	}
}
