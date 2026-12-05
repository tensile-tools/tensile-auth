package auth_test

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

func (f *fixture) pat(t *testing.T, owner auth.Principal, scopes ...string) (auth.Token, auth.SessionInfo) {
	t.Helper()
	tok, info, err := f.svc.CreatePAT(t.Context(), owner, auth.PATSpec{Name: "CI", Scopes: scopes})
	if err != nil {
		t.Fatalf("CreatePAT: %v", err)
	}
	return tok, info
}

func (f *fixture) grant(t *testing.T, owner auth.Principal, refresh bool, scopes ...string) auth.Grant {
	t.Helper()
	g, err := f.svc.Grant(t.Context(), owner, auth.GrantSpec{Client: "app", Scopes: scopes, Refresh: refresh})
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	return g
}

func TestPATAuthenticatesAndIsListed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice", "repo", "read:org")
	tok, info := f.pat(t, human, "repo")
	if got := tok.Reveal()[:4]; got != "tsp_" {
		t.Fatalf("PAT prefix = %q, want tsp_", got)
	}
	p := f.mustAuth(t, tok)
	if p.Kind != auth.SessionPAT || p.User != "alice" || !slices.Equal(p.Scopes, []string{"repo"}) || p.IsAgent() {
		t.Fatalf("PAT principal = %+v", p)
	}
	if !info.ExpiresAt.Equal(t0.Add(30 * 24 * time.Hour)) {
		t.Fatalf("default PAT expiry = %v, want 30 days", info.ExpiresAt)
	}
	list, err := f.svc.Sessions(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(list, func(s auth.SessionInfo) bool { return s.Kind == auth.SessionPAT && s.Name == "CI" }) {
		t.Fatalf("Sessions doesn't list the PAT: %+v", list)
	}
	if _, err := f.svc.Rotate(t.Context(), tok.Reveal()); !errors.Is(err, auth.ErrNotRotatable) {
		t.Fatalf("Rotate(PAT) err = %v, want ErrNotRotatable", err)
	}
	if err := f.svc.Revoke(t.Context(), info.ID); err != nil {
		t.Fatal(err)
	}
	f.mustReject(t, tok, auth.ReasonRevoked)
}

func TestPATLifetimes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice", "repo")
	ctx := t.Context()
	if _, _, err := f.svc.CreatePAT(ctx, human, auth.PATSpec{Name: "x", TTL: 367 * 24 * time.Hour}); !errors.Is(err, auth.ErrExpiryExceeded) {
		t.Fatalf("PAT longer than PATMax: err = %v, want ErrExpiryExceeded", err)
	}
	tok, _, err := f.svc.CreatePAT(ctx, human, auth.PATSpec{Name: "x", TTL: 200 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(89 * 24 * time.Hour)
	f.mustAuth(t, tok)
	f.clock.Advance(90 * 24 * time.Hour)
	f.mustReject(t, tok, auth.ReasonIdle)
}

func TestCreatePATNeedsAFreshHumanSession(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, human := f.human(t, "alice", "repo")
	patTok, _ := f.pat(t, human, "repo")
	pat := f.mustAuth(t, patTok)
	agentTok, _ := f.delegate(t, human, auth.DelegateSpec{Agent: f.agent(t, human, "repo").ID})
	agent := f.mustAuth(t, agentTok)
	g := f.grant(t, human, false, "repo")
	for name, owner := range map[string]auth.Principal{"PAT": pat, "agent": agent, "OAuth": g.Principal} {
		if _, _, err := f.svc.CreatePAT(ctx, owner, auth.PATSpec{Name: "x"}); !errors.Is(err, auth.ErrStepUpRequired) {
			t.Errorf("CreatePAT from a %s: err = %v, want ErrStepUpRequired", name, err)
		}
	}
	f.clock.Advance(auth.PATFreshFor + time.Second)
	if _, _, err := f.svc.CreatePAT(ctx, human, auth.PATSpec{Name: "x"}); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("CreatePAT from a stale session: err = %v, want ErrStepUpRequired", err)
	}
	if denied := f.stored(t, auth.EventAccessDenied); len(denied) != 4 {
		t.Fatalf("recorded %d access_denied events, want 4", len(denied))
	}
}

func TestAppTokensAreNeverFresh(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice", "repo")
	patTok, _ := f.pat(t, human, "repo")
	g := f.grant(t, human, true, "repo")
	refresh, err := f.svc.Inspect(t.Context(), g.Refresh.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]auth.Principal{
		"PAT": f.mustAuth(t, patTok), "OAuth": f.mustAuth(t, g.Access), "refresh": refresh,
	} {
		if p.AuthenticatedAt.IsZero() {
			t.Fatalf("%s: AuthenticatedAt is zero, so the test proves nothing", name)
		}
		if p.Fresh(t0, time.Hour) {
			t.Errorf("a %s principal is fresh", name)
		}
	}
	proof := auth.Proof{User: "alice", Method: auth.MethodPasskey, At: t0}
	for _, tok := range []auth.Token{patTok, g.Access, g.Refresh} {
		if _, _, err := f.svc.StepUp(t.Context(), tok.Reveal(), proof); err == nil {
			t.Errorf("StepUp(%v) succeeded", tok)
		}
	}
	if !human.Fresh(t0, time.Hour) {
		t.Fatal("the human session isn't fresh, so the test proves nothing")
	}
}

func TestGrantsOnlyNarrow(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, human := f.human(t, "alice", "repo", "read:org")
	g := f.grant(t, human, true, "repo")
	for name, fn := range map[string]func() error{
		"PAT": func() error {
			_, _, err := f.svc.CreatePAT(ctx, human, auth.PATSpec{Name: "x", Scopes: []string{"admin"}})
			return err
		},
		"grant": func() error {
			_, err := f.svc.Grant(ctx, human, auth.GrantSpec{Client: "app", Scopes: []string{"repo", "admin"}})
			return err
		},
		"refresh": func() error {
			_, err := f.svc.RefreshGrant(ctx, g.Refresh.Reveal(), auth.GrantSpec{Client: "app", Scopes: []string{"read:org"}})
			return err
		},
	} {
		if err := fn(); !errors.Is(err, auth.ErrScopeExceeded) {
			t.Errorf("%s with a scope the owner lacks: err = %v, want ErrScopeExceeded", name, err)
		}
	}
	g = f.grant(t, human, true, "read:org", "repo")
	narrow, err := f.svc.RefreshGrant(ctx, g.Refresh.Reveal(), auth.GrantSpec{Client: "app", Scopes: []string{"repo"}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.mustAuth(t, narrow.Access).Scopes, []string{"repo"}) {
		t.Fatal("refresh didn't narrow the scopes")
	}
	agentTok, _ := f.delegate(t, human, auth.DelegateSpec{Agent: f.agent(t, human, "repo").ID})
	if _, err := f.svc.Grant(ctx, f.mustAuth(t, agentTok), auth.GrantSpec{Client: "app"}); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("Grant approved by an agent: err = %v, want ErrInvalidInput", err)
	}
}

func TestGrantNeedsALiveApprover(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice", "repo")
	if err := f.svc.Revoke(t.Context(), human.Session); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Grant(t.Context(), human, auth.GrantSpec{Client: "app"}); !errors.Is(err, auth.ErrParentInactive) {
		t.Fatalf("Grant approved by a revoked session: err = %v, want ErrParentInactive", err)
	}
	list, err := f.svc.Sessions(t.Context(), "alice")
	if err != nil || len(list) != 1 {
		t.Fatalf("Sessions = %d, %v; want only the revoked human session", len(list), err)
	}
}

func TestGrantNeedsAFreshHumanSession(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice", "repo")
	f.clock.Advance(auth.GrantFreshFor + time.Second)
	if _, err := f.svc.Grant(t.Context(), human, auth.GrantSpec{Client: "app"}); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("Grant from a stale session: err = %v, want ErrStepUpRequired", err)
	}
	if denied := f.stored(t, auth.EventAccessDenied); len(denied) != 1 || denied[0].Reason != auth.ReasonNotFresh {
		t.Fatalf("access_denied events = %+v, want one not_fresh", denied)
	}
}

func TestRefreshTokensDontAuthenticate(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice", "repo")
	g := f.grant(t, human, true, "repo")
	if got := g.Refresh.Reveal()[:4]; got != "tsr_" {
		t.Fatalf("refresh prefix = %q, want tsr_", got)
	}
	f.mustReject(t, g.Refresh, auth.ReasonKindMismatch)
	p := f.mustAuth(t, g.Access)
	if p.Kind != auth.SessionOAuth || p.Client != "app" || p.Parent == "" {
		t.Fatalf("access principal = %+v", p)
	}
	if _, err := f.svc.RefreshGrant(t.Context(), g.Access.Reveal(), auth.GrantSpec{Client: "app"}); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("refreshing with an access token: err = %v, want ErrUnauthenticated", err)
	}
	if _, err := f.svc.RefreshGrant(t.Context(), g.Refresh.Reveal(), auth.GrantSpec{Client: "other"}); auth.ReasonOf(err) != auth.ReasonClientMismatch {
		t.Fatalf("refreshing as another client: err = %v, want reason client_mismatch", err)
	}
}

func TestRefreshRotatesAndReuseRevokesTheGrant(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, human := f.human(t, "alice", "repo")
	g := f.grant(t, human, true, "repo")
	next, err := f.svc.RefreshGrant(ctx, g.Refresh.Reveal(), auth.GrantSpec{Client: "app"})
	if err != nil {
		t.Fatal(err)
	}
	f.mustAuth(t, g.Access)
	f.mustAuth(t, next.Access)
	if _, err := f.svc.RefreshGrant(ctx, g.Refresh.Reveal(), auth.GrantSpec{Client: "app"}); !errors.Is(err, auth.ErrRotateConflict) {
		t.Fatalf("old refresh token within grace: err = %v, want ErrRotateConflict", err)
	}
	f.clock.Advance(time.Minute)
	if _, err := f.svc.RefreshGrant(ctx, g.Refresh.Reveal(), auth.GrantSpec{Client: "app"}); !errors.Is(err, auth.ErrTokenReused) {
		t.Fatalf("old refresh token after grace: err = %v, want ErrTokenReused", err)
	}
	f.mustReject(t, g.Access, auth.ReasonRevoked)
	f.mustReject(t, next.Access, auth.ReasonRevoked)
	if _, err := f.svc.RefreshGrant(ctx, next.Refresh.Reveal(), auth.GrantSpec{Client: "app"}); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("current refresh token after reuse: err = %v, want ErrUnauthenticated", err)
	}
}

func TestConcurrentRefreshHasOneWinner(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice", "repo")
	g := f.grant(t, human, true, "repo")
	const n = 8
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		wins int
	)
	for range n {
		wg.Go(func() {
			_, err := f.svc.RefreshGrant(t.Context(), g.Refresh.Reveal(), auth.GrantSpec{Client: "app"})
			switch {
			case err == nil:
				mu.Lock()
				wins++
				mu.Unlock()
			case !errors.Is(err, auth.ErrRotateConflict):
				t.Errorf("RefreshGrant: %v", err)
			}
		})
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d concurrent refreshes won, want 1", wins)
	}
	live := 0
	list, err := f.svc.Sessions(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range list {
		if s.Kind == auth.SessionOAuth && s.RevokedAt.IsZero() {
			live++
		}
	}
	if live != 2 {
		t.Fatalf("%d live access tokens, want 2: losers' tokens must be revoked", live)
	}
}

func TestGrantLifetimes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice", "repo")
	long := f.grant(t, human, false, "repo")
	if !long.Principal.ExpiresAt.Equal(t0.Add(366 * 24 * time.Hour)) {
		t.Fatalf("grant without refresh expires %v, want OAuthMax", long.Principal.ExpiresAt)
	}
	short := f.grant(t, human, true, "repo")
	if !short.Principal.ExpiresAt.Equal(t0.Add(auth.DefaultAccessTTL)) {
		t.Fatalf("access token with refresh expires %v, want 1 hour", short.Principal.ExpiresAt)
	}
	if _, err := f.svc.Grant(t.Context(), human, auth.GrantSpec{Client: "app", AccessTTL: 400 * 24 * time.Hour}); !errors.Is(err, auth.ErrExpiryExceeded) {
		t.Fatalf("AccessTTL beyond OAuthMax: err = %v, want ErrExpiryExceeded", err)
	}
	// The grant outlives the session that approved it.
	if err := f.svc.Revoke(t.Context(), human.Session); err != nil {
		t.Fatal(err)
	}
	f.mustAuth(t, long.Access)
	if err := f.svc.RevokeUser(t.Context(), "alice"); err != nil {
		t.Fatal(err)
	}
	f.mustReject(t, long.Access, auth.ReasonRevoked)
	f.mustReject(t, short.Access, auth.ReasonRevoked)
}

func TestTokenExchangeFromAppTokensOnlyNarrows(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, human := f.human(t, "alice", "repo", "read:org")
	agent := f.agent(t, human, "repo", "read:org")
	patTok, patInfo := f.pat(t, human, "repo")
	pat := f.mustAuth(t, patTok)
	tok, p := f.delegate(t, pat, auth.DelegateSpec{Agent: agent.ID, Scopes: []string{"repo"}})
	if p.Parent != patInfo.ID || p.Depth != 1 {
		t.Fatalf("delegated principal = %+v", p)
	}
	if _, _, err := f.svc.Delegate(t.Context(), pat, auth.DelegateSpec{Agent: agent.ID, Scopes: []string{"read:org"}}); !errors.Is(err, auth.ErrScopeExceeded) {
		t.Fatalf("delegating a scope the PAT lacks: err = %v, want ErrScopeExceeded", err)
	}
	if err := f.svc.Revoke(t.Context(), patInfo.ID); err != nil {
		t.Fatal(err)
	}
	f.mustReject(t, tok, auth.ReasonRevoked)
}

func TestLeakedAppTokensAreRevoked(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	_, human := f.human(t, "alice", "repo")
	pat, _ := f.pat(t, human, "repo")
	g := f.grant(t, human, true, "repo")
	for name, tok := range map[string]auth.Token{"PAT": pat, "refresh": g.Refresh} {
		ok, err := f.svc.RevokeLeaked(ctx, tok.Reveal(), "https://github.com/o/r/blob/0/.env")
		if err != nil || !ok {
			t.Fatalf("RevokeLeaked(%s) = %v, %v; want true", name, ok, err)
		}
	}
	f.mustReject(t, pat, auth.ReasonRevoked)
	f.mustReject(t, g.Access, auth.ReasonRevoked)
}

func TestRecoveryCodeAloneCantMintCredentials(t *testing.T) {
	t.Parallel()
	// The hold after a recovery has its own tests; this one checks the
	// assurance rule alone.
	f := newFixture(t, auth.WithRecoveryHold(0))
	ctx := t.Context()
	recovery := auth.Proof{User: "alice", Method: auth.MethodRecovery, Factor: "recovery", At: t0}
	tok, p, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{Scopes: []string{"repo"}, Proofs: []auth.Proof{recovery}})
	if err != nil {
		t.Fatal(err)
	}
	if !p.RecoveryOnly() || !p.Fresh(t0, auth.PATFreshFor) {
		t.Fatalf("recovery session: RecoveryOnly %v, Fresh %v; want both true", p.RecoveryOnly(), p.Fresh(t0, auth.PATFreshFor))
	}
	if _, _, perr := f.svc.CreatePAT(ctx, p, auth.PATSpec{Name: "ci", Scopes: []string{"repo"}}); !errors.Is(perr, auth.ErrStrongerFactorRequired) || !errors.Is(perr, auth.ErrStepUpRequired) {
		t.Fatalf("CreatePAT from a recovery code: err = %v, want ErrStrongerFactorRequired matching ErrStepUpRequired", perr)
	}
	if _, gerr := f.svc.Grant(ctx, p, auth.GrantSpec{Client: "app", Scopes: []string{"repo"}}); !errors.Is(gerr, auth.ErrStrongerFactorRequired) {
		t.Fatalf("Grant from a recovery code: err = %v, want ErrStrongerFactorRequired", gerr)
	}
	denied := f.stored(t, auth.EventAccessDenied)
	if len(denied) != 2 || denied[0].Reason != auth.ReasonRecoveryOnly || denied[1].Reason != auth.ReasonRecoveryOnly {
		t.Fatalf("access_denied events = %+v, want two recovery_only", denied)
	}

	// Stepping up with a passkey lifts the restriction.
	_, stepped, err := f.svc.StepUp(ctx, tok.Reveal(), passkeyProof("alice", t0))
	if err != nil {
		t.Fatal(err)
	}
	if stepped.RecoveryOnly() {
		t.Fatal("a session stepped up with a passkey is still RecoveryOnly")
	}
	if _, _, err := f.svc.CreatePAT(ctx, stepped, auth.PATSpec{Name: "ci", Scopes: []string{"repo"}}); err != nil {
		t.Fatalf("CreatePAT after a passkey step-up: %v", err)
	}
}

func TestRecoveryOnlyCoversRecoveryWithFederation(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		methods []auth.Method
		want    bool
	}{
		"recovery":            {[]auth.Method{auth.MethodRecovery}, true},
		"recovery, federated": {[]auth.Method{auth.MethodFederated, auth.MethodRecovery}, true},
		"recovery, TOTP":      {[]auth.Method{auth.MethodRecovery, auth.MethodTOTP}, false},
		"recovery, passkey":   {[]auth.Method{auth.MethodPasskey, auth.MethodRecovery}, false},
		"federated":           {[]auth.Method{auth.MethodFederated}, false},
		"no proofs":           {nil, false},
	} {
		if got := (auth.Principal{Methods: tc.methods}).RecoveryOnly(); got != tc.want {
			t.Errorf("%s: RecoveryOnly = %v, want %v", name, got, tc.want)
		}
	}
}

// TestRefreshKeepsTheResource checks that every token of a grant carries
// its resource, that a refresh copies it from the stored grant, and that
// a refresh naming another resource is refused (invariant 157).
func TestRefreshKeepsTheResource(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	const mcp = "https://mcp.example.com/mcp"
	_, human := f.human(t, "alice", "notes:read")
	g, err := f.svc.Grant(ctx, human, auth.GrantSpec{Client: "app", Scopes: []string{"notes:read"}, Refresh: true, Resource: mcp})
	if err != nil {
		t.Fatal(err)
	}
	if got := f.mustAuth(t, g.Access); got.Resource != mcp {
		t.Fatalf("access token Resource = %q, want %q", got.Resource, mcp)
	}
	if p, inspectErr := f.svc.Inspect(ctx, g.Refresh.Reveal()); inspectErr != nil || p.Resource != mcp {
		t.Fatalf("refresh token Resource = %q, %v; want %q", p.Resource, inspectErr, mcp)
	}
	if _, err = f.svc.RefreshGrant(ctx, g.Refresh.Reveal(),
		auth.GrantSpec{Client: "app", Resource: "https://other.example.com/mcp"}); !errors.Is(err, auth.ErrResourceMismatch) {
		t.Fatalf("refresh for another resource: err = %v, want ErrResourceMismatch", err)
	}
	next, err := f.svc.RefreshGrant(ctx, g.Refresh.Reveal(), auth.GrantSpec{Client: "app"})
	if err != nil {
		t.Fatal(err)
	}
	if got := f.mustAuth(t, next.Access); got.Resource != mcp {
		t.Fatalf("refreshed access token Resource = %q, want %q", got.Resource, mcp)
	}
	again, err := f.svc.RefreshGrant(ctx, next.Refresh.Reveal(), auth.GrantSpec{Client: "app", Resource: mcp})
	if err != nil || again.Principal.Resource != mcp {
		t.Fatalf("refresh naming the same resource = %q, %v", again.Principal.Resource, err)
	}
	plain := f.grant(t, human, false, "notes:read")
	if got := f.mustAuth(t, plain.Access); got.Resource != "" {
		t.Fatalf("grant without a resource has Resource %q", got.Resource)
	}
}
