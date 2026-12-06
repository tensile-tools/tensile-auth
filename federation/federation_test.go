package federation_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/federation"
	"tensile.tools/auth/memstore"
)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type fixture struct {
	store *memstore.Store
	svc   *auth.Service
	fed   *federation.Federation
	cfg   federation.Config
	idp   *fakeOIDC
	gh    *fakeGitHub
	clock *clock

	mu       sync.Mutex
	signUp   federation.SignUpFunc
	other    bool
	observed []auth.Event
}

type option func(*federation.Config)

func withoutSignUp() option { return func(c *federation.Config) { c.SignUp = nil } }

func newFixture(t *testing.T, opts ...option) *fixture {
	t.Helper()
	return newFixtureWithKey(t, testAuditKey(), opts...)
}

// newFixtureWithKey returns a fixture whose service has the audit key
// key, or no audit key when key is nil.
func newFixtureWithKey(t *testing.T, key []byte, opts ...option) *fixture {
	t.Helper()
	// ID tokens carry real times, so the service clock starts at now.
	f := &fixture{store: memstore.New(), idp: newFakeOIDC(t), gh: newFakeGitHub(t), clock: &clock{now: time.Now()}}
	f.svc = f.newService(t, key)
	var err error
	google, err := federation.NewOIDC(t.Context(), federation.OIDCConfig{
		Name: "google", Issuer: f.idp.issuer(), ClientID: f.idp.clientID, ClientSecret: f.idp.secret,
		RedirectURL: "https://app.example/callback/google",
	})
	if err != nil {
		t.Fatal(err)
	}
	github, err := federation.NewGitHub(federation.GitHubConfig{
		ClientID: f.gh.clientID, ClientSecret: f.gh.secret, RedirectURL: "https://app.example/callback/github",
		BaseURL: f.gh.srv.URL, APIURL: f.gh.srv.URL + "/api",
	})
	if err != nil {
		t.Fatal(err)
	}
	// By default, the application creates an account for every sign-up.
	f.signUp = func(_ context.Context, ext federation.External) (auth.UserID, error) {
		return auth.UserID("new-" + ext.Subject), nil
	}
	cfg := federation.Config{
		Providers: []federation.Provider{google, github},
		SignUp: func(ctx context.Context, ext federation.External) (auth.UserID, error) {
			f.mu.Lock()
			hook := f.signUp
			f.mu.Unlock()
			return hook(ctx, ext)
		},
		OtherSignIn: func(context.Context, auth.UserID) (bool, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.other, nil
		},
	}
	for _, o := range opts {
		o(&cfg)
	}
	f.cfg = cfg
	if f.fed, err = federation.New(f.svc, f.store, cfg); err != nil {
		t.Fatal(err)
	}
	return f
}

// newService returns a service on the fixture's store and clock with the
// audit key key, or no audit key when key is nil.
func (f *fixture) newService(t *testing.T, key []byte) *auth.Service {
	t.Helper()
	opts := []auth.Option{auth.WithClock(f.clock.Now), auth.WithObserver(func(_ context.Context, ev auth.Event) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.observed = append(f.observed, ev)
	})}
	if key != nil {
		opts = append(opts, auth.WithAuditKey(key))
	}
	svc, err := auth.New(f.store, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// restart replaces the fixture's service and Federation with ones on the
// same store and providers, as a restarted server with the audit key key,
// or no audit key when key is nil, would have.
func (f *fixture) restart(t *testing.T, key []byte) {
	t.Helper()
	f.svc = f.newService(t, key)
	fed, err := federation.New(f.svc, f.store, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.fed = fed
}

// testAuditKey returns a random audit key for a test service. auth.New
// refuses a key whose bytes all have the same value, such as
// make([]byte, auth.MinAuditKeySize).
func testAuditKey() []byte {
	key := make([]byte, auth.MinAuditKeySize)
	_, _ = rand.Read(key) // crypto/rand.Read never returns an error.
	return key
}

func (f *fixture) setSignUp(fn federation.SignUpFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signUp = fn
}

func (f *fixture) setOtherSignIn(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.other = v
}

func (f *fixture) observedKinds() []auth.EventKind {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []auth.EventKind
	for i := range f.observed {
		out = append(out, f.observed[i].Kind)
	}
	return out
}

// beginGoogle starts a sign-in with Google bound to "browser-1" and returns
// the callback query for subject.
func (f *fixture) beginGoogle(t *testing.T, subject, email string) url.Values {
	t.Helper()
	authURL, err := f.fed.BeginSignIn(t.Context(), "google", "browser-1")
	if err != nil {
		t.Fatal(err)
	}
	return f.idp.approve(authURL, subject, email)
}

func (f *fixture) signInGoogle(t *testing.T, subject, email string) (federation.SignIn, error) {
	t.Helper()
	return f.fed.FinishSignIn(t.Context(), "browser-1", f.beginGoogle(t, subject, email))
}

func (f *fixture) mustSignInGoogle(t *testing.T, subject string) federation.SignIn {
	t.Helper()
	res, err := f.signInGoogle(t, subject, subject+"@example.com")
	if err != nil {
		t.Fatalf("FinishSignIn: %v (reason %q)", err, auth.ReasonOf(err))
	}
	return res
}

// passkeyUser starts a fresh, multi-factor session for u, as a passkey
// sign-in would.
func (f *fixture) passkeyUser(t *testing.T, u auth.UserID) auth.Principal {
	t.Helper()
	_, p, err := f.svc.StartSession(t.Context(), u, auth.StartOptions{Proofs: []auth.Proof{{
		User: u, Method: auth.MethodPasskey, Factor: "passkey:01", At: f.clock.Now(), UserVerified: true,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (f *fixture) addPasskey(t *testing.T, u auth.UserID) {
	t.Helper()
	rec := auth.CredentialRecord{ID: []byte("cred-" + u), User: u, CreatedAt: f.clock.Now(), Data: []byte("{}")}
	if err := f.store.InsertCredential(t.Context(), rec, false, auth.Event{Kind: auth.EventPasskeyAdded, At: f.clock.Now(), User: u}); err != nil {
		t.Fatal(err)
	}
}

// linkGoogle links the Google account subject to who.
func (f *fixture) linkGoogle(t *testing.T, who auth.Principal, subject string) (federation.Identity, error) {
	t.Helper()
	authURL, err := f.fed.BeginLink(t.Context(), who, "google")
	if err != nil {
		t.Fatal(err)
	}
	return f.fed.FinishLink(t.Context(), who, f.idp.approve(authURL, subject, subject+"@example.com"))
}

func (f *fixture) identities(t *testing.T, u auth.UserID) []federation.Identity {
	t.Helper()
	ids, err := f.fed.List(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

func (f *fixture) events(t *testing.T, kinds ...auth.EventKind) []auth.Event {
	t.Helper()
	evs, err := f.svc.Events(t.Context(), auth.EventFilter{Kinds: kinds, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

func wantRejected(t *testing.T, err error, reason auth.Reason) {
	t.Helper()
	if !errors.Is(err, auth.ErrFactorRejected) || err.Error() != auth.ErrFactorRejected.Error() {
		t.Fatalf("err = %v, want exactly ErrFactorRejected", err)
	}
	if got := auth.ReasonOf(err); got != reason {
		t.Fatalf("reason = %q, want %q", got, reason)
	}
}

func TestSignUpAndSignIn(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	first := f.mustSignInGoogle(t, "alice-google")
	if !first.Created || first.Proof.User != "new-alice-google" || first.Proof.Method != auth.MethodFederated ||
		first.Proof.UserVerified || first.External.Email != "alice-google@example.com" || !first.External.EmailVerified {
		t.Fatalf("sign-up = %+v", first)
	}
	f.clock.Advance(time.Minute)
	again := f.mustSignInGoogle(t, "alice-google")
	if again.Created || again.Proof.User != "new-alice-google" || again.Proof.Factor != first.Proof.Factor {
		t.Fatalf("second sign-in = %+v", again)
	}
	ids := f.identities(t, "new-alice-google")
	if len(ids) != 1 || ids[0].Provider != "google" || ids[0].Subject != "alice-google" ||
		!ids[0].LastUsedAt.Equal(f.clock.Now()) || !ids[0].CreatedAt.Equal(f.clock.Now().Add(-time.Minute)) {
		t.Fatalf("identities = %+v", ids)
	}
	// The proof starts a session that is neither fresh nor multi-factor.
	_, p, err := f.svc.StartSession(ctx, again.Proof.User, auth.StartOptions{Proofs: []auth.Proof{again.Proof}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Fresh(f.clock.Now(), time.Hour) || p.MultiFactor() {
		t.Fatalf("federated session = %+v", p)
	}
	// The audit log names the identity without its subject.
	linked := f.events(t, auth.EventIdentityLinked)
	if len(linked) != 1 || linked[0].User != "new-alice-google" || linked[0].Factor != first.Proof.Factor ||
		!keyedLabel.MatchString(first.Proof.Factor) {
		t.Fatalf("identity_linked = %+v", linked)
	}
}

// keyedLabel matches the audit label of a Google identity under an audit
// key: the provider and a 128-bit pseudonym.
var keyedLabel = regexp.MustCompile(`^federated:google:[0-9a-f]{32}$`)

// The audit label of an identity is keyed, so someone with a copy of the
// log can't name a sign-in by hashing candidate subjects, such as every
// GitHub user ID. Lookups use the issuer and subject, so a service with
// another key, or none, still signs the same identity in.
func TestFederatedLabelIsKeyed(t *testing.T) {
	t.Parallel()
	key := testAuditKey()
	f := newFixtureWithKey(t, key)
	first := f.mustSignInGoogle(t, "alice-google")
	label := first.Proof.Factor
	if !keyedLabel.MatchString(label) || strings.Contains(label, "alice-google") {
		t.Fatalf("label %q isn't federated:google: and 32 hexadecimal digits", label)
	}
	// The unkeyed hash that anyone can compute appears nowhere in it.
	sum := sha256.Sum256([]byte(f.idp.issuer() + "\x00" + "alice-google"))
	if strings.Contains(label, hex.EncodeToString(sum[:8])) {
		t.Fatalf("label %q holds the unkeyed SHA-256 of the issuer and subject", label)
	}
	if again := f.mustSignInGoogle(t, "alice-google"); again.Proof.Factor != label {
		t.Fatalf("the same identity and key gave labels %q and %q", label, again.Proof.Factor)
	}
	if bob := f.mustSignInGoogle(t, "bob-google"); bob.Proof.Factor == label {
		t.Fatal("two identities gave the same label")
	}

	// Another key gives another label, and the identity stays linked.
	f.restart(t, testAuditKey())
	other := f.mustSignInGoogle(t, "alice-google")
	if other.Created || other.Proof.User != first.Proof.User {
		t.Fatalf("after a change of key, sign-in = %+v, want the existing account", other)
	}
	if !keyedLabel.MatchString(other.Proof.Factor) || other.Proof.Factor == label {
		t.Fatalf("another key gave label %q, want a different keyed label than %q", other.Proof.Factor, label)
	}
	// Without a key, the identity still signs in, and the label names no
	// identity.
	f.restart(t, nil)
	if none := f.mustSignInGoogle(t, "alice-google"); none.Created || none.Proof.User != first.Proof.User ||
		none.Proof.Factor != "federated:google" {
		t.Fatalf("without a key, sign-in = %+v, want the existing account and label federated:google", none)
	}
	// The original key gives the original label back.
	f.restart(t, key)
	if back := f.mustSignInGoogle(t, "alice-google"); back.Proof.Factor != label {
		t.Fatalf("the original key gave label %q, want %q", back.Proof.Factor, label)
	}
}

// Link, unlink, and sign-in name an identity with the same keyed label,
// so the log still connects them.
func TestFederatedLabelIsTheSameInEveryEvent(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	who := f.passkeyUser(t, "alice")
	f.addPasskey(t, "alice")
	if _, err := f.linkGoogle(t, who, "alice-google"); err != nil {
		t.Fatal(err)
	}
	in := f.mustSignInGoogle(t, "alice-google")
	if err := f.fed.Unlink(ctx, who, f.idp.issuer(), "alice-google"); err != nil {
		t.Fatal(err)
	}
	linked, unlinked := f.events(t, auth.EventIdentityLinked), f.events(t, auth.EventIdentityUnlinked)
	if len(linked) != 1 || len(unlinked) != 1 || !keyedLabel.MatchString(in.Proof.Factor) ||
		linked[0].Factor != in.Proof.Factor || unlinked[0].Factor != in.Proof.Factor {
		t.Fatalf("sign-in label %q, identity_linked %+v, identity_unlinked %+v", in.Proof.Factor, linked, unlinked)
	}
}

// Without an audit key, an identity's label is the provider alone, like
// the email label "email": an unkeyed hash of a public user ID would name
// the person to anyone with the log.
func TestFederatedLabelWithoutAKeyNamesNoIdentity(t *testing.T) {
	t.Parallel()
	f := newFixtureWithKey(t, nil)
	ctx := t.Context()
	who := f.passkeyUser(t, "alice")
	f.addPasskey(t, "alice")
	if _, err := f.linkGoogle(t, who, "alice-google"); err != nil {
		t.Fatal(err)
	}
	in := f.mustSignInGoogle(t, "alice-google")
	if in.Proof.User != "alice" || in.Proof.Factor != "federated:google" {
		t.Fatalf("sign-in = %+v, want alice with label federated:google", in)
	}
	if err := f.fed.Unlink(ctx, who, f.idp.issuer(), "alice-google"); err != nil {
		t.Fatal(err)
	}
	evs := f.events(t, auth.EventIdentityLinked, auth.EventIdentityUnlinked)
	if len(evs) != 2 {
		t.Fatalf("events = %+v, want identity_linked and identity_unlinked", evs)
	}
	for i := range evs {
		if evs[i].Factor != "federated:google" {
			t.Errorf("%s label = %q, want federated:google", evs[i].Kind, evs[i].Factor)
		}
	}
}

func TestGitHubSignIn(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	signIn := func(login string) federation.SignIn {
		t.Helper()
		authURL, err := f.fed.BeginSignIn(ctx, "github", "browser-1")
		if err != nil {
			t.Fatal(err)
		}
		cb := f.gh.approve(authURL, githubUser{ID: 4242, Login: login, Email: "octo@example.com"})
		res, err := f.fed.FinishSignIn(ctx, "browser-1", cb)
		if err != nil {
			t.Fatalf("FinishSignIn: %v (reason %q)", err, auth.ReasonOf(err))
		}
		return res
	}
	first := signIn("octocat")
	if first.External.Issuer != f.gh.srv.URL || first.External.Subject != "4242" || first.External.Login != "octocat" ||
		first.External.Email != "octo@example.com" || !first.External.EmailVerified || !first.Created {
		t.Fatalf("GitHub sign-up = %+v", first)
	}
	// An unverified primary address isn't reported, even when another
	// address is verified.
	authURL, err := f.fed.BeginSignIn(ctx, "github", "browser-1")
	if err != nil {
		t.Fatal(err)
	}
	cb := f.gh.approve(authURL, githubUser{ID: 4343, Login: "mallory", Email: "victim@example.com", Unverified: true})
	unverified, err := f.fed.FinishSignIn(ctx, "browser-1", cb)
	if err != nil {
		t.Fatalf("FinishSignIn: %v (reason %q)", err, auth.ReasonOf(err))
	}
	if unverified.External.Email != "" || unverified.External.EmailVerified {
		t.Fatalf("an unverified primary address was reported: %+v", unverified.External)
	}
	// A renamed account is the same identity: the subject is the ID.
	renamed := signIn("octo-renamed")
	if renamed.Created || renamed.Proof.User != first.Proof.User {
		t.Fatalf("renamed account signed in as %+v, want %s", renamed, first.Proof.User)
	}
	// A code redeemed with another sign-in's verifier fails PKCE.
	a, err := f.fed.BeginSignIn(ctx, "github", "browser-1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.fed.BeginSignIn(ctx, "github", "browser-1")
	if err != nil {
		t.Fatal(err)
	}
	codeA := f.gh.approve(a, githubUser{ID: 4242, Login: "octocat"})
	stateB := f.gh.approve(b, githubUser{ID: 4242, Login: "octocat"})
	_, err = f.fed.FinishSignIn(ctx, "browser-1", url.Values{"state": stateB["state"], "code": codeA["code"]})
	wantRejected(t, err, federation.ReasonProviderError)
}

// A callback works once, only in the browser that began it, only before
// the ceremony expires, and only for the kind of ceremony it began.
func TestStateIsSingleUseAndBound(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	cb := f.beginGoogle(t, "alice-google", "")
	if _, err := f.fed.FinishSignIn(ctx, "browser-1", cb); err != nil {
		t.Fatal(err)
	}
	_, err := f.fed.FinishSignIn(ctx, "browser-1", cb)
	wantRejected(t, err, auth.ReasonCeremonyInvalid)

	// Another browser: the victim's browser finishing the attacker's
	// sign-in (login CSRF) fails, and uses the state up.
	cb = f.beginGoogle(t, "mallory-google", "")
	_, err = f.fed.FinishSignIn(ctx, "victim-browser", cb)
	wantRejected(t, err, auth.ReasonCeremonyInvalid)
	_, err = f.fed.FinishSignIn(ctx, "browser-1", cb)
	wantRejected(t, err, auth.ReasonCeremonyInvalid)

	for name, q := range map[string]url.Values{
		"no state":      {"code": {"x"}},
		"unknown state": {"state": {"made-up"}, "code": {"x"}},
	} {
		_, err = f.fed.FinishSignIn(ctx, "browser-1", q)
		if auth.ReasonOf(err) != auth.ReasonCeremonyInvalid {
			t.Errorf("%s: err = %v (%q)", name, err, auth.ReasonOf(err))
		}
	}

	cb = f.beginGoogle(t, "alice-google", "")
	f.clock.Advance(10*time.Minute + time.Second)
	_, err = f.fed.FinishSignIn(ctx, "browser-1", cb)
	wantRejected(t, err, auth.ReasonCeremonyInvalid)

	// A link ceremony can't finish a sign-in, even with its session ID as
	// the binding.
	who := f.passkeyUser(t, "bob")
	authURL, err := f.fed.BeginLink(ctx, who, "google")
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.fed.FinishSignIn(ctx, string(who.Session), f.idp.approve(authURL, "bob-google", ""))
	wantRejected(t, err, auth.ReasonCeremonyInvalid)
	if _, err := f.fed.BeginSignIn(ctx, "google", ""); !errors.Is(err, auth.ErrInvalidInput) {
		t.Fatalf("BeginSignIn without a binding: err = %v, want ErrInvalidInput", err)
	}
}

// The ID token's nonce must be this sign-in's, and the code must be
// redeemed with this sign-in's PKCE verifier.
func TestNonceAndPKCEAreEnforced(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	// An authorization code injected from another sign-in: the provider
	// rejects it, because the verifier doesn't match its challenge.
	stolen := f.beginGoogle(t, "alice-google", "")
	mine := f.beginGoogle(t, "mallory-google", "")
	_, err := f.fed.FinishSignIn(ctx, "browser-1", url.Values{"state": mine["state"], "code": stolen["code"]})
	wantRejected(t, err, federation.ReasonProviderError)

	for name, tamper := range map[string]func(map[string]any){
		"another nonce": func(c map[string]any) { c["nonce"] = "replayed-nonce" },
		"no nonce":      func(c map[string]any) { delete(c, "nonce") },
	} {
		f.idp.setTamper(tamper)
		_, err := f.signInGoogle(t, "alice-google", "")
		if auth.ReasonOf(err) != federation.ReasonProviderError {
			t.Errorf("%s: err = %v (%q)", name, err, auth.ReasonOf(err))
		}
	}
	if ids := f.identities(t, "new-alice-google"); len(ids) != 0 {
		t.Fatalf("a rejected sign-in linked %+v", ids)
	}
}

// An ID token must come from the issuer, for this client, unexpired, and
// signed with a key from the issuer's key set.
func TestIDTokenValidation(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	called := false
	f.setSignUp(func(context.Context, federation.External) (auth.UserID, error) {
		called = true
		return "new", nil
	})
	now := time.Now()
	for name, tamper := range map[string]func(map[string]any){
		"wrong audience": func(c map[string]any) { c["aud"] = "another-client" },
		"extra audience": func(c map[string]any) { c["aud"] = []string{"client-1", "another-client"}; c["azp"] = "another-client" },
		"wrong issuer":   func(c map[string]any) { c["iss"] = "https://evil.example" },
		"expired":        func(c map[string]any) { c["exp"] = now.Add(-time.Minute).Unix() },
		"no subject":     func(c map[string]any) { delete(c, "sub") },
	} {
		f.idp.setTamper(tamper)
		_, err := f.signInGoogle(t, "alice-google", "")
		if auth.ReasonOf(err) != federation.ReasonProviderError {
			t.Errorf("%s: err = %v (%q)", name, err, auth.ReasonOf(err))
		}
	}
	f.idp.setTamper(nil)
	f.idp.setSigningKey(newRSAKey(t))
	_, err := f.signInGoogle(t, "alice-google", "")
	wantRejected(t, err, federation.ReasonProviderError)
	if called {
		t.Fatal("the sign-up hook saw an invalid ID token")
	}
}

// A callback naming another issuer (RFC 9207) or carrying an error fails.
func TestIssuerMixUpIsRejected(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	cb := f.beginGoogle(t, "alice-google", "")
	cb.Set("iss", f.gh.srv.URL)
	_, err := f.fed.FinishSignIn(t.Context(), "browser-1", cb)
	wantRejected(t, err, auth.ReasonFactorInvalid)

	cb = f.beginGoogle(t, "alice-google", "")
	cb.Set("error", "access_denied")
	_, err = f.fed.FinishSignIn(t.Context(), "browser-1", cb)
	wantRejected(t, err, federation.ReasonProviderError)

	// The right issuer is accepted.
	cb = f.beginGoogle(t, "alice-google", "")
	cb.Set("iss", f.idp.issuer())
	if _, err := f.fed.FinishSignIn(t.Context(), "browser-1", cb); err != nil {
		t.Fatal(err)
	}
}

// An identity nobody holds never attaches to an existing account because
// the email address matches, and the failure looks like any other.
func TestEmailCollisionNeverLinks(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	// alice signs in with a passkey; her application account has the
	// address alice@example.com.
	accounts := map[string]auth.UserID{"alice@example.com": "alice"}
	cases := map[string]federation.SignUpFunc{
		// The application refuses addresses that already have an account.
		"hook refuses": func(_ context.Context, ext federation.External) (auth.UserID, error) {
			if _, taken := accounts[ext.Email]; taken {
				return "", nil
			}
			return "new", nil
		},
		// A careless application returns the existing account.
		"hook returns the existing account": func(_ context.Context, ext federation.External) (auth.UserID, error) {
			return accounts[ext.Email], nil
		},
	}
	var reference error
	for name, hook := range cases {
		f := newFixture(t)
		f.addPasskey(t, "alice")
		f.setSignUp(hook)
		_, err := f.signInGoogle(t, "attacker-google", "alice@example.com")
		wantRejected(t, err, federation.ReasonSignUpDeclined)
		if ids := f.identities(t, "alice"); len(ids) != 0 {
			t.Fatalf("%s: the attacker's identity was linked to alice: %+v", name, ids)
		}
		// The same failure as a bad state.
		_, bad := f.fed.FinishSignIn(ctx, "browser-1", url.Values{"state": {"made-up"}})
		if err.Error() != bad.Error() || !errors.Is(bad, auth.ErrFactorRejected) {
			t.Fatalf("%s: %v and %v look different", name, err, bad)
		}
		reference = err
	}
	// Without a hook, an unknown identity fails the same way.
	f := newFixture(t, withoutSignUp())
	f.addPasskey(t, "alice")
	_, err := f.signInGoogle(t, "attacker-google", "alice@example.com")
	wantRejected(t, err, auth.ReasonFactorUnknown)
	if err.Error() != reference.Error() {
		t.Fatalf("%v and %v look different", err, reference)
	}
	// alice's own Google account, linked while she was signed in, signs
	// her in; the attacker's account with the same address still doesn't.
	if _, ierr := f.linkGoogle(t, f.passkeyUser(t, "alice"), "alice-google"); ierr != nil {
		t.Fatal(ierr)
	}
	if res := f.mustSignInGoogle(t, "alice-google"); res.Proof.User != "alice" {
		t.Fatalf("alice's identity signed in as %s", res.Proof.User)
	}
	_, err = f.signInGoogle(t, "attacker-google", "alice@example.com")
	wantRejected(t, err, auth.ReasonFactorUnknown)
	// Every failure is audited with its reason, for operators only.
	rejected := f.events(t, auth.EventFactorRejected)
	if len(rejected) != 2 || rejected[0].Action != federation.ActionFinishSignIn || rejected[0].Reason != auth.ReasonFactorUnknown {
		t.Fatalf("factor_rejected events = %+v", rejected)
	}
}

// The library never creates accounts: only the hook does, and it can
// attach a new identity only to an account without a sign-in method.
func TestSignUpNeedsTheHook(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withoutSignUp())
	_, err := f.signInGoogle(t, "carol-google", "")
	wantRejected(t, err, auth.ReasonFactorUnknown)

	f = newFixture(t)
	f.setSignUp(func(context.Context, federation.External) (auth.UserID, error) { return "", nil })
	_, err = f.signInGoogle(t, "carol-google", "")
	wantRejected(t, err, federation.ReasonSignUpDeclined)

	outage := errors.New("database is down")
	f.setSignUp(func(context.Context, federation.External) (auth.UserID, error) { return "", outage })
	if _, err = f.signInGoogle(t, "carol-google", ""); !errors.Is(err, outage) || errors.Is(err, auth.ErrFactorRejected) {
		t.Fatalf("hook error: err = %v, want a server error", err)
	}
	if evs := f.events(t, auth.EventIdentityLinked); len(evs) != 0 {
		t.Fatalf("identities linked without the hook's account: %+v", evs)
	}
}

func TestSignUpHookCantAttachToAnExistingAccount(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.mustSignInGoogle(t, "dave-google") // creates new-dave-google
	f.addPasskey(t, "erin")
	// An account that removed its last passkey keeps its recovery codes,
	// and can keep a TOTP factor: both mark an existing account.
	ctx := t.Context()
	if err := f.store.ReplaceRecoveryCodes(ctx, "frank", [][32]byte{{1}}, auth.Event{
		Kind: auth.EventRecoveryCodesCreated, At: f.clock.Now(), User: "frank",
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.PutTOTP(ctx, auth.TOTPRecord{User: "grace", Sealed: []byte("sealed"), CreatedAt: f.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, existing := range []auth.UserID{"new-dave-google", "erin", "frank", "grace"} {
		f.setSignUp(func(context.Context, federation.External) (auth.UserID, error) { return existing, nil })
		_, err := f.signInGoogle(t, "intruder-google", "")
		wantRejected(t, err, federation.ReasonSignUpDeclined)
		for _, id := range f.identities(t, existing) {
			if id.Subject == "intruder-google" {
				t.Fatalf("the hook attached an identity to %s, which already signs in", existing)
			}
		}
	}
}

func TestLinkNeedsAFreshHumanSession(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	fresh := f.passkeyUser(t, "alice")

	federated := f.mustSignInGoogle(t, "bob-google")
	_, bob, err := f.svc.StartSession(ctx, federated.Proof.User, auth.StartOptions{Proofs: []auth.Proof{federated.Proof}})
	if err != nil {
		t.Fatal(err)
	}
	agent := fresh
	agent.Kind, agent.Agent = auth.SessionAgent, "agt_1"
	pat := fresh
	pat.Kind = auth.SessionPAT
	recovery := auth.Proof{User: "erin", Method: auth.MethodRecovery, Factor: "recovery", At: f.clock.Now()}
	_, erin, err := f.svc.StartSession(ctx, "erin", auth.StartOptions{Proofs: []auth.Proof{recovery}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ierr := f.fed.BeginLink(ctx, erin, "google"); !errors.Is(ierr, auth.ErrStrongerFactorRequired) {
		t.Errorf("BeginLink from a recovery code: ierr = %v, want ErrStrongerFactorRequired", ierr)
	}
	stale := f.passkeyUser(t, "carol")
	f.clock.Advance(federation.FreshFor + time.Second)
	for name, who := range map[string]auth.Principal{
		"federated sign-in": bob, "agent": agent, "PAT": pat, "stale": stale, "anonymous": {},
	} {
		if _, ierr := f.fed.BeginLink(ctx, who, "google"); !errors.Is(ierr, auth.ErrStepUpRequired) {
			t.Errorf("BeginLink from %s: ierr = %v, want ErrStepUpRequired", name, ierr)
		}
		if _, ierr := f.fed.FinishLink(ctx, who, url.Values{}); !errors.Is(ierr, auth.ErrStepUpRequired) {
			t.Errorf("FinishLink from %s: ierr = %v, want ErrStepUpRequired", name, ierr)
		}
	}
	// A session that goes stale between begin and finish can't finish.
	who := f.passkeyUser(t, "dave")
	authURL, err := f.fed.BeginLink(ctx, who, "google")
	if err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(federation.FreshFor + time.Second)
	if _, err := f.fed.FinishLink(ctx, who, f.idp.approve(authURL, "dave-google", "")); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("FinishLink from a session gone stale: err = %v, want ErrStepUpRequired", err)
	}
	if ids := f.identities(t, "dave"); len(ids) != 0 {
		t.Fatalf("a stale session linked %+v", ids)
	}
}

func TestLinkIsBoundToItsSession(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	first, second := f.passkeyUser(t, "alice"), f.passkeyUser(t, "alice")
	mallory := f.passkeyUser(t, "mallory")
	for name, finisher := range map[string]auth.Principal{"another session of the user": second, "another user": mallory} {
		authURL, err := f.fed.BeginLink(ctx, first, "google")
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.fed.FinishLink(ctx, finisher, f.idp.approve(authURL, "alice-google", ""))
		if auth.ReasonOf(err) != auth.ReasonCeremonyInvalid {
			t.Errorf("finishing from %s: err = %v (%q)", name, err, auth.ReasonOf(err))
		}
	}
	// A sign-in ceremony can't finish a link.
	_, err := f.fed.FinishLink(ctx, first, f.beginGoogle(t, "alice-google", ""))
	wantRejected(t, err, auth.ReasonCeremonyInvalid)
	if ids := f.identities(t, "mallory"); len(ids) != 0 {
		t.Fatalf("mallory got %+v", ids)
	}
}

func TestLinkIsAudited(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := auth.WithClient(t.Context(), "198.51.100.7")
	who := f.passkeyUser(t, "alice")
	authURL, err := f.fed.BeginLink(ctx, who, "google")
	if err != nil {
		t.Fatal(err)
	}
	id, err := f.fed.FinishLink(ctx, who, f.idp.approve(authURL, "alice-google", ""))
	if err != nil {
		t.Fatal(err)
	}
	if id.Provider != "google" || id.Issuer != f.idp.issuer() || id.Subject != "alice-google" {
		t.Fatalf("linked identity = %+v", id)
	}
	evs := f.events(t, auth.EventIdentityLinked)
	if len(evs) != 1 || evs[0].User != "alice" || evs[0].Session != who.Session || evs[0].Client != "198.51.100.7" ||
		!strings.HasPrefix(evs[0].Factor, "federated:google:") || strings.Contains(evs[0].Factor, "alice-google") {
		t.Fatalf("identity_linked = %+v", evs)
	}
	if !slices.Contains(f.observedKinds(), auth.EventIdentityLinked) {
		t.Fatal("the observer didn't see identity_linked")
	}
	// The linked identity signs alice in.
	if res := f.mustSignInGoogle(t, "alice-google"); res.Proof.User != "alice" || res.Created {
		t.Fatalf("sign-in with the linked identity = %+v", res)
	}
}

func TestIdentityCantLinkToTwoAccounts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if _, err := f.linkGoogle(t, f.passkeyUser(t, "alice"), "shared-google"); err != nil {
		t.Fatal(err)
	}
	for _, u := range []auth.UserID{"bob", "alice"} {
		if _, err := f.linkGoogle(t, f.passkeyUser(t, u), "shared-google"); !errors.Is(err, auth.ErrFactorExists) {
			t.Fatalf("linking alice's identity to %s: err = %v, want ErrFactorExists", u, err)
		}
	}
	if ids := f.identities(t, "bob"); len(ids) != 0 {
		t.Fatalf("bob got %+v", ids)
	}
	if res := f.mustSignInGoogle(t, "shared-google"); res.Proof.User != "alice" {
		t.Fatalf("the identity signs in %s, want alice", res.Proof.User)
	}
	if evs := f.events(t, auth.EventIdentityLinked); len(evs) != 1 {
		t.Fatalf("recorded %d identity_linked events, want 1", len(evs))
	}
}

func TestUnlinkRules(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	// The application signed alice in itself, for example with its own
	// password, so the session has no methods and is fresh by time.
	_, alice, err := f.svc.StartSession(ctx, "alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ierr := f.linkGoogle(t, alice, "alice-google"); ierr != nil {
		t.Fatal(ierr)
	}
	iss := f.idp.issuer()
	if ierr := f.fed.Unlink(ctx, alice, iss, "nobody"); !errors.Is(ierr, auth.ErrNotFound) {
		t.Fatalf("unlinking an unknown identity: ierr = %v, want ErrNotFound", ierr)
	}
	if ierr := f.fed.Unlink(ctx, f.passkeyUser(t, "mallory"), iss, "alice-google"); !errors.Is(ierr, auth.ErrNotFound) {
		t.Fatalf("unlinking another user's identity: ierr = %v, want ErrNotFound", ierr)
	}
	// The last sign-in method the library knows stays, unless the
	// application reports another.
	if ierr := f.fed.Unlink(ctx, alice, iss, "alice-google"); !errors.Is(ierr, federation.ErrLastSignInMethod) {
		t.Fatalf("unlinking the last method: ierr = %v, want ErrLastSignInMethod", ierr)
	}
	f.setOtherSignIn(true)
	if ierr := f.fed.Unlink(ctx, alice, iss, "alice-google"); ierr != nil {
		t.Fatalf("unlinking with another method the application manages: %v", ierr)
	}
	f.setOtherSignIn(false)
	// With a passkey, or a second identity, the identity can go.
	bob := f.passkeyUser(t, "bob")
	for _, s := range []string{"bob-1", "bob-2"} {
		if _, ierr := f.linkGoogle(t, bob, s); ierr != nil {
			t.Fatal(ierr)
		}
	}
	if ierr := f.fed.Unlink(ctx, bob, iss, "bob-1"); ierr != nil {
		t.Fatal(ierr)
	}
	if ierr := f.fed.Unlink(ctx, bob, iss, "bob-2"); !errors.Is(ierr, federation.ErrLastSignInMethod) {
		t.Fatalf("unlinking bob's last method: ierr = %v, want ErrLastSignInMethod", ierr)
	}
	f.addPasskey(t, "bob")
	if ierr := f.fed.Unlink(ctx, bob, iss, "bob-2"); ierr != nil {
		t.Fatal(ierr)
	}
	// A stale session, or one signed in only through a provider, can't
	// unlink.
	f.clock.Advance(federation.FreshFor + time.Second)
	if ierr := f.fed.Unlink(ctx, bob, iss, "bob-2"); !errors.Is(ierr, auth.ErrStepUpRequired) {
		t.Fatalf("unlinking from a stale session: ierr = %v, want ErrStepUpRequired", ierr)
	}
	carol := f.mustSignInGoogle(t, "carol-google")
	_, carolSession, err := f.svc.StartSession(ctx, carol.Proof.User, auth.StartOptions{Proofs: []auth.Proof{carol.Proof}})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.fed.Unlink(ctx, carolSession, iss, "carol-google"); !errors.Is(err, auth.ErrStepUpRequired) {
		t.Fatalf("unlinking from a federated session: err = %v, want ErrStepUpRequired", err)
	}
	// A password counts as another sign-in method, unless an administrator
	// invalidated it.
	_, dave, err := f.svc.StartSession(ctx, "dave", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"dave-1", "dave-2"} {
		if _, ierr := f.linkGoogle(t, dave, s); ierr != nil {
			t.Fatal(ierr)
		}
	}
	email := auth.EmailRecord{Key: "dave@example.com", Address: "dave@example.com", User: "dave", CreatedAt: f.clock.Now()}
	if ierr := f.store.ClaimEmail(ctx, auth.EmailClaim{Record: email, Hash: auth.PasswordInvalid, At: f.clock.Now()}); ierr != nil {
		t.Fatal(ierr)
	}
	if ierr := f.fed.Unlink(ctx, dave, iss, "dave-1"); ierr != nil {
		t.Fatal(ierr)
	}
	if ierr := f.fed.Unlink(ctx, dave, iss, "dave-2"); !errors.Is(ierr, federation.ErrLastSignInMethod) {
		t.Fatalf("unlinking with only an invalidated password: ierr = %v, want ErrLastSignInMethod", ierr)
	}
	ps := auth.PasswordSet{User: "dave", Hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA", Want: 1, At: f.clock.Now()}
	if ierr := f.store.SetPassword(ctx, ps, auth.Event{Kind: auth.EventPasswordChanged, User: "dave"}); ierr != nil {
		t.Fatal(ierr)
	}
	if ierr := f.fed.Unlink(ctx, dave, iss, "dave-2"); ierr != nil {
		t.Fatalf("unlinking with a password: %v", ierr)
	}
	unlinked := f.events(t, auth.EventIdentityUnlinked)
	if len(unlinked) != 5 || unlinked[0].User != "alice" || unlinked[0].Session != alice.Session || unlinked[0].Factor == "" {
		t.Fatalf("identity_unlinked events = %+v", unlinked)
	}
}

func TestUnlinkEndsFederatedSessions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	bobTok, bob, err := f.svc.StartSession(ctx, "bob", auth.StartOptions{Proofs: []auth.Proof{{
		User: "bob", Method: auth.MethodPasskey, Factor: "passkey:01", At: f.clock.Now(), UserVerified: true,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	f.addPasskey(t, "bob")
	if _, err = f.linkGoogle(t, bob, "bob-google"); err != nil {
		t.Fatal(err)
	}
	// Bob also signed in through Google elsewhere, and from a phone with
	// his passkey.
	in := f.mustSignInGoogle(t, "bob-google")
	fedTok, _, err := f.svc.StartSession(ctx, "bob", auth.StartOptions{Proofs: []auth.Proof{in.Proof}})
	if err != nil {
		t.Fatal(err)
	}
	phoneTok, _, err := f.svc.StartSession(ctx, "bob", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.fed.Unlink(ctx, bob, f.idp.issuer(), "bob-google"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Authenticate(ctx, fedTok.Reveal()); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("the Google session after unlinking: err = %v, want ErrUnauthenticated", err)
	}
	for name, tok := range map[string]string{"phone": phoneTok.Reveal()} {
		if _, err := f.svc.Authenticate(ctx, tok); err != nil {
			t.Fatalf("the %s session ended too: %v", name, err)
		}
	}
	// The session that unlinked stays signed in.
	if _, err := f.svc.Authenticate(ctx, bobTok.Reveal()); err != nil {
		t.Fatalf("the unlinking session ended: %v", err)
	}
}

func TestConfigIsChecked(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newFixture(t)
	gh := func(name, base string) federation.Provider {
		t.Helper()
		p, err := federation.NewGitHub(federation.GitHubConfig{Name: name, ClientID: "c", RedirectURL: "https://app.example/cb", BaseURL: base})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, cfg := range map[string]federation.Config{
		"no providers":   {},
		"duplicate name": {Providers: []federation.Provider{gh("a", "https://a.example"), gh("a", "https://b.example")}},
		"duplicate issuer": {Providers: []federation.Provider{
			gh("a", "https://a.example"), gh("b", "https://a.example"),
		}},
		"long ceremonies": {Providers: []federation.Provider{gh("a", "")}, CeremonyTTL: time.Hour},
	} {
		if _, err := federation.New(f.svc, f.store, cfg); !errors.Is(err, federation.ErrConfig) {
			t.Errorf("%s: err = %v, want ErrConfig", name, err)
		}
	}
	for name, cfg := range map[string]federation.GitHubConfig{
		"bad name":        {Name: "Git Hub", ClientID: "c", RedirectURL: "https://app.example/cb"},
		"no client":       {RedirectURL: "https://app.example/cb"},
		"API without web": {ClientID: "c", RedirectURL: "https://app.example/cb", APIURL: "https://api.example"},
		"relative URL":    {ClientID: "c", RedirectURL: "https://app.example/cb", BaseURL: "github.example"},
	} {
		if _, err := federation.NewGitHub(cfg); !errors.Is(err, federation.ErrConfig) {
			t.Errorf("%s: err = %v, want ErrConfig", name, err)
		}
	}
	if _, err := federation.NewOIDC(ctx, federation.OIDCConfig{Name: "x", Issuer: f.idp.issuer()}); !errors.Is(err, federation.ErrConfig) {
		t.Errorf("OIDC without a client: err = %v, want ErrConfig", err)
	}
	if _, err := f.fed.BeginSignIn(ctx, "unknown", "browser-1"); !errors.Is(err, auth.ErrInvalidInput) {
		t.Errorf("unknown provider: err = %v, want ErrInvalidInput", err)
	}
}
