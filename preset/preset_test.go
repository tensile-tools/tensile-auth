package preset_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/password"
	"tensile.tools/auth/preset"
)

// TestReleasedPresetsNeverChange compares every preset with its golden
// files. UPDATE_GOLDEN=1 writes the files of a new preset, and never
// overwrites one: a released preset's expansion is frozen, and a change
// ships as a new version.
func TestReleasedPresetsNeverChange(t *testing.T) {
	t.Parallel()
	for _, name := range preset.Names() {
		p := preset.MustGet(name)
		js, err := json.MarshalIndent(p, "", "  ") //nolint:musttag // auth.Policy has no tags; its field names are part of the golden form.
		if err != nil {
			t.Fatal(err)
		}
		for ext, got := range map[string][]byte{".json": append(js, '\n'), ".txt": []byte(p.Describe())} {
			path := filepath.Join("testdata", strings.ReplaceAll(string(name), "@", "_v")+ext)
			want, err := os.ReadFile(path)
			if errors.Is(err, os.ErrNotExist) && os.Getenv("UPDATE_GOLDEN") == "1" {
				if err = os.WriteFile(path, got, 0o600); err != nil {
					t.Fatal(err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s: %v (a new preset? run UPDATE_GOLDEN=1 go test ./preset/)", name, err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s changed: %s no longer matches. A released preset never changes; release %s@2 instead.\n--- got\n%s\n--- want\n%s",
					name, path, strings.Split(string(name), "@")[0], got, want)
			}
		}
	}
}

func TestGetReturnsACopy(t *testing.T) {
	t.Parallel()
	p := preset.MustGet(preset.Standard)
	p.ASVS.Misses[0].ID = "changed"
	p.ASVS.Deviations[0].Note = "changed"
	again := preset.MustGet(preset.Standard)
	if again.ASVS.Misses[0].ID == "changed" || again.ASVS.Deviations[0].Note == "changed" {
		t.Fatalf("changing one copy changed the preset: %+v", again)
	}
	if _, err := preset.Get("standard"); !errors.Is(err, preset.ErrUnknown) {
		t.Fatalf("Get without a version: err = %v, want ErrUnknown", err)
	}
	if _, err := preset.Get("standard@2"); !errors.Is(err, preset.ErrUnknown) {
		t.Fatalf("Get of an unreleased version: err = %v, want ErrUnknown", err)
	}
	if preset.Default != preset.Standard || preset.Names()[0] != preset.Default {
		t.Fatalf("the default is %s, first in Names %s", preset.Default, preset.Names()[0])
	}
}

type checker struct{}

func (checker) Breached(context.Context, string) (bool, error) { return false, nil }

type allow struct{}

func (allow) Allow(context.Context, auth.Attempt) (time.Duration, error) { return 0, nil }
func (allow) Report(context.Context, auth.Attempt, bool)                 {}

func TestPresetsStateTheirLevelHonestly(t *testing.T) {
	t.Parallel()
	assessment, err := os.ReadFile(filepath.Join("..", "docs", "security", "asvs-5.0.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range preset.Names() {
		p := preset.MustGet(name)
		misses := map[string]bool{}
		for _, r := range p.ASVS.Misses {
			misses[r.ID] = true
			if r.Level != 2 || r.Note == "" {
				t.Errorf("%s: miss %+v isn't a Level 2 requirement with a note", name, r)
			}
		}
		for _, r := range p.ASVS.Deviations {
			if r.Note == "" || !bytes.Contains(assessment, []byte("| "+r.ID+" |")) && !bytes.Contains(assessment, []byte(r.ID+",")) {
				t.Errorf("%s: deviation %s has no note or no row in docs/security/asvs-5.0.md", name, r.ID)
			}
		}
		// A single-factor full session misses 6.3.3; a breached-password
		// check that isn't required misses 6.2.12.
		if (p.FullSession < auth.AssuranceMulti) != misses["6.3.3"] {
			t.Errorf("%s: full session %v, but 6.3.3 missed: %v", name, p.FullSession, misses["6.3.3"])
		}
		if p.Passwords && (p.Breached != preset.BreachedRequired) != misses["6.2.12"] {
			t.Errorf("%s: breached check %s, but 6.2.12 missed: %v", name, p.Breached, misses["6.2.12"])
		}
		if (p.ASVS.Level == 2) != (len(p.ASVS.Misses) == 0) {
			t.Errorf("%s: Level %d with misses %v", name, p.ASVS.Level, p.ASVS.Misses)
		}
		if p.ASVS.Level == 2 && (!p.Recovery.Gate || p.FullSession != auth.AssuranceMulti || (p.Passwords && p.MinLength < 15)) {
			t.Errorf("%s claims Level 2 without the gate, multi-factor sessions, and 15 characters", name)
		}
		// The expansion works: the service and the password package
		// accept it.
		svc, err := auth.New(memstore.New(), p.ServiceOptions(auth.WithLimiter(allow{}), auth.WithAuditKey(testAuditKey()))...)
		if err != nil {
			t.Fatalf("%s: auth.New: %v", name, err)
		}
		if !p.Passwords {
			if _, err = p.PasswordConfig(password.Config{}); !errors.Is(err, password.ErrConfig) {
				t.Errorf("%s: PasswordConfig without passwords: err = %v, want ErrConfig", name, err)
			}
			continue
		}
		cfg, err := p.PasswordConfig(password.Config{Mailer: password.MailerFunc(func(context.Context, password.Message) error { return nil }), Breached: checker{}})
		if err != nil {
			t.Fatalf("%s: PasswordConfig: %v", name, err)
		}
		if cfg.Verification != p.Verification || cfg.MinLength != p.MinLength || cfg.ConfirmTTL != p.ConfirmTTL || cfg.ResetTTL != p.ResetTTL {
			t.Errorf("%s: PasswordConfig = %+v", name, cfg)
		}
		if _, err = password.New(svc, memstore.New(), cfg); err != nil {
			t.Errorf("%s: password.New: %v", name, err)
		}
	}
	if s := preset.MustGet(preset.Standard).Describe(); !strings.HasPrefix(s, "standard@1: ASVS Level 1, and Level 2 except 6.2.12 and 6.3.3\n") {
		t.Errorf("Describe starts %q", strings.SplitN(s, "\n", 2)[0])
	}
}

// TestPresetsThatNeedTheBreachCheck covers the presets that refuse a
// configuration without the breached-password check: strict@1, and
// consumer@1, whose 8-character minimum allows the short passwords that
// breach lists hold most.
func TestPresetsThatNeedTheBreachCheck(t *testing.T) {
	t.Parallel()
	for _, name := range []preset.Name{preset.Strict, preset.Consumer} {
		if _, err := preset.MustGet(name).PasswordConfig(password.Config{}); !errors.Is(err, password.ErrConfig) {
			t.Fatalf("%s without the breached-password check: err = %v, want ErrConfig", name, err)
		}
	}
	for _, name := range []preset.Name{preset.Standard} {
		if _, err := preset.MustGet(name).PasswordConfig(password.Config{}); err != nil {
			t.Fatalf("%s without the check: %v", name, err)
		}
	}
}

func TestStrictHoldsFullSessionsUntilRecovery(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, name := range []preset.Name{preset.Strict, preset.PasskeyOnly} {
		p := preset.MustGet(name)
		store := memstore.New()
		svc, err := auth.New(store, p.ServiceOptions(auth.WithAuditKey(testAuditKey()))...)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		if err = store.InsertCredential(ctx, auth.CredentialRecord{ID: []byte("c"), User: "alice", CreatedAt: now}, true, auth.Event{Kind: auth.EventPasskeyAdded, At: now, User: "alice"}); err != nil {
			t.Fatal(err)
		}
		_, who, err := svc.StartSession(ctx, "alice", auth.StartOptions{Proofs: []auth.Proof{{User: "alice", Method: auth.MethodPasskey, Factor: "passkey", At: now, UserVerified: true}}})
		if err != nil {
			t.Fatal(err)
		}
		var r *auth.Refusal
		if err = svc.Require(ctx, who, p.Need("app.dashboard")); !errors.As(err, &r) || r.Code != auth.CodeSetupIncomplete {
			t.Fatalf("%s: a passkey session before recovery codes: err = %v, want setup_incomplete", name, err)
		}
	}
	// Without a gate, the same session passes.
	p := preset.MustGet(preset.Standard)
	if len(p.ServiceOptions()) != 1 {
		t.Fatalf("standard@1 sets %d options, want the policy only", len(p.ServiceOptions()))
	}
}

func TestNudgesFollowThePreset(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	never := time.Time{}
	none := auth.Setup{}
	passkey := auth.Setup{Passkeys: 1}
	codes := auth.Setup{RecoveryCodes: 10, RecoveryConfirmed: true}
	cases := []struct {
		name        preset.Name
		setup       auth.Setup
		lastOffered time.Time
		want        preset.Offer
	}{
		{preset.Standard, none, never, preset.Offer{Kind: preset.OfferPasskey}},
		{preset.Standard, none, now.Add(-71 * time.Hour), preset.Offer{}},
		{preset.Standard, none, now.Add(-72 * time.Hour), preset.Offer{Kind: preset.OfferPasskey}},
		{preset.Standard, passkey, never, preset.Offer{}},
		{preset.Consumer, none, never, preset.Offer{Kind: preset.OfferPasskey}},
		{preset.Consumer, none, now.Add(-6 * 24 * time.Hour), preset.Offer{}},
		{preset.Consumer, none, now.Add(-7 * 24 * time.Hour), preset.Offer{Kind: preset.OfferPasskey}},
		// Strict: recovery codes first, then a second factor, required
		// whatever lastOffered says.
		{preset.Strict, none, now, preset.Offer{Kind: preset.OfferRecoveryCodes, Required: true}},
		{preset.Strict, passkey, now, preset.Offer{Kind: preset.OfferRecoveryCodes, Required: true}},
		{preset.Strict, codes, now, preset.Offer{Kind: preset.OfferSecondFactor, Required: true}},
		{preset.Strict, auth.Setup{Passkeys: 1, RecoveryCodes: 10}, now, preset.Offer{Kind: preset.OfferRecoveryCodes, Required: true}},
		{preset.Strict, auth.Setup{Passkeys: 1, TOTP: true}, now, preset.Offer{}},
		{preset.Strict, auth.Setup{TOTP: true, RecoveryCodes: 10, RecoveryConfirmed: true}, never, preset.Offer{}},
		// Passkey only: confirmed recovery codes are required, then a
		// second passkey is nudged weekly.
		{preset.PasskeyOnly, auth.Setup{Passkeys: 2}, now, preset.Offer{Kind: preset.OfferRecoveryCodes, Required: true}},
		{preset.PasskeyOnly, auth.Setup{Passkeys: 1, RecoveryCodes: 10, RecoveryConfirmed: true}, never, preset.Offer{Kind: preset.OfferSecondPasskey}},
		{preset.PasskeyOnly, auth.Setup{Passkeys: 1, RecoveryCodes: 10, RecoveryConfirmed: true}, now.Add(-24 * time.Hour), preset.Offer{}},
		{preset.PasskeyOnly, auth.Setup{Passkeys: 2, RecoveryCodes: 10, RecoveryConfirmed: true}, never, preset.Offer{}},
	}
	for i, c := range cases {
		if got := preset.MustGet(c.name).ShouldOffer(c.setup, c.lastOffered, now); got != c.want {
			t.Errorf("case %d, %s with %+v: offer %+v, want %+v", i, c.name, c.setup, got, c.want)
		}
	}
}

// testAuditKey returns a random audit key for a test service. auth.New
// refuses a key whose bytes all have the same value, such as
// make([]byte, auth.MinAuditKeySize).
func testAuditKey() []byte {
	key := make([]byte, auth.MinAuditKeySize)
	_, _ = rand.Read(key) // crypto/rand.Read never returns an error.
	return key
}
