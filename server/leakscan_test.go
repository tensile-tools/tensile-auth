package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/leakscan"
)

func TestALeakedAppKeyIsRevoked(t *testing.T) {
	t.Parallel()
	gh, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := newV1ServerWith(t, func(d *deps) {
		d.leakscan = []leakscan.Option{leakscan.WithKeySource(func(context.Context) ([]leakscan.PublicKey, error) {
			return []leakscan.PublicKey{{ID: "k1", Key: &gh.PublicKey}}, nil
		})}
	})
	other, _, err := s.a.deps.db.createAppKey(t.Context(), "other", s.a.svc.Runtime().Now())
	if err != nil {
		t.Fatal(err)
	}
	report := func(tok string) (int, []byte) {
		body, merr := json.Marshal([]map[string]string{{"token": tok, "type": "tensile_app_key", "url": "https://github.com/o/r/blob/1/.env"}})
		if merr != nil {
			t.Fatal(merr)
		}
		digest := sha256.Sum256(body)
		sig, rerr := ecdsa.SignASN1(rand.Reader, gh, digest[:])
		if rerr != nil {
			t.Fatal(rerr)
		}
		req, rerr := http.NewRequestWithContext(t.Context(), http.MethodPost, s.url+"/auth/leakscan", bytes.NewReader(body))
		if rerr != nil {
			t.Fatal(rerr)
		}
		req.Header.Set(leakscan.HeaderKeyID, "k1")
		req.Header.Set(leakscan.HeaderSignature, base64.StdEncoding.EncodeToString(sig))
		res, rerr := http.DefaultClient.Do(req)
		if rerr != nil {
			t.Fatal(rerr)
		}
		defer res.Body.Close()
		var out bytes.Buffer
		if _, rerr := out.ReadFrom(res.Body); rerr != nil {
			t.Fatal(rerr)
		}
		return res.StatusCode, out.Bytes()
	}
	status, body := report(s.key)
	if status != http.StatusOK || !strings.Contains(string(body), leakscan.LabelTruePositive) {
		t.Fatalf("report: %d %s", status, body)
	}
	if status, _ := s.call(t, http.MethodGet, "/v1/meta", s.key, nil); status != http.StatusUnauthorized {
		t.Errorf("the leaked key still works: %d", status)
	}
	keys, err := s.a.deps.db.listAppKeys(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if k.id == other.id && !k.revokedAt.IsZero() {
			t.Error("another app key was revoked")
		}
	}
	events, err := s.a.svc.Events(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{"server.app_key_leaked"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Source != "https://github.com/o/r/blob/1/.env" {
		t.Errorf("app_key_leaked events: %+v", events)
	}
	// An unsigned report changes nothing.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.url+"/auth/leakscan", strings.NewReader("[]"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("unsigned report: %d", res.StatusCode)
	}
}

// TestALeakedAppKeyIsRetriedWhenTheRevocationFails checks that a failed
// revocation answers 503, so the provider retries, and never labels the
// key handled while it stays live.
func TestALeakedAppKeyIsRetriedWhenTheRevocationFails(t *testing.T) {
	t.Parallel()
	gh, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := newV1ServerWith(t, func(d *deps) {
		d.leakscan = []leakscan.Option{leakscan.WithKeySource(func(context.Context) ([]leakscan.PublicKey, error) {
			return []leakscan.PublicKey{{ID: "k1", Key: &gh.PublicKey}}, nil
		})}
	})
	db := s.a.deps.db.sql
	// The store fails every revocation, as in an outage.
	if _, err = db.ExecContext(t.Context(), `CREATE TRIGGER fail_revoke BEFORE UPDATE ON auth_server_app_keys
		BEGIN SELECT RAISE(ABORT, 'database down'); END`); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal([]map[string]string{{"token": s.key, "type": "tensile_app_key", "url": "https://github.com/o/r/blob/1/.env"}})
	if err != nil {
		t.Fatal(err)
	}
	report := func() int {
		digest := sha256.Sum256(body)
		sig, err := ecdsa.SignASN1(rand.Reader, gh, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.url+"/auth/leakscan", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(leakscan.HeaderKeyID, "k1")
		req.Header.Set(leakscan.HeaderSignature, base64.StdEncoding.EncodeToString(sig))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if status := report(); status != http.StatusServiceUnavailable {
		t.Fatalf("report during the outage: %d, want 503", status)
	}
	if status, _ := s.call(t, http.MethodGet, "/v1/meta", s.key, nil); status != http.StatusOK {
		t.Fatalf("the key should still be live after a failed revocation: %d", status)
	}
	// After recovery, the provider's retry revokes the key.
	if _, err := db.ExecContext(t.Context(), "DROP TRIGGER fail_revoke"); err != nil {
		t.Fatal(err)
	}
	if status := report(); status != http.StatusOK {
		t.Fatalf("retry after recovery: %d", status)
	}
	if status, _ := s.call(t, http.MethodGet, "/v1/meta", s.key, nil); status != http.StatusUnauthorized {
		t.Errorf("the leaked key still works after the retry: %d", status)
	}
}
