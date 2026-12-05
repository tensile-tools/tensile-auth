package main

// audit_test.go: the audit log's hash chain catches a changed event once
// the event is sealed, and UnsealedAudit reports the events it can't
// cover yet.

import (
	"database/sql"
	"net/http"
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/sqlitestore"
)

// tamper changes the action of the newest event, straight in SQLite.
func tamper(t *testing.T, path, action string) {
	t.Helper()
	db, err := sql.Open("sqlite3", sqlitestore.DSN(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(),
		`UPDATE auth_events SET action = ? WHERE seq = (SELECT MAX(seq) FROM auth_events)`, action); err != nil {
		t.Fatalf("tamper: %v", err)
	}
}

func TestAuditLogTamperDetection(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	hh, alice, _, _ := ta.seedHousehold()
	ta.newAgent(hh, ta.tokenOf(alice), ScopeRead)
	ctx := t.Context()

	evs, err := ta.svc.Events(ctx, auth.EventFilter{})
	if err != nil || len(evs) == 0 {
		t.Fatalf("svc.Events returned %d events (error %v), want some", len(evs), err)
	}
	// Before sealing, every event is unsealed, and a change to one is
	// invisible to VerifyAudit.
	unsealed, _, err := ta.svc.UnsealedAudit(ctx)
	if err != nil || unsealed == 0 {
		t.Fatalf("UnsealedAudit = %d (error %v), want the events not sealed yet", unsealed, err)
	}
	tamper(t, ta.authDBPath, "unsealed.forgery")
	if _, err := ta.svc.VerifyAudit(ctx); err != nil {
		t.Fatalf("VerifyAudit failed before anything was sealed: %v", err)
	}

	// svc.Run seals once a minute in the server; the test seals directly.
	if _, err := ta.svc.SealAudit(ctx); err != nil {
		t.Fatalf("SealAudit: %v", err)
	}
	if n, _, err := ta.svc.UnsealedAudit(ctx); err != nil || n != 0 {
		t.Errorf("UnsealedAudit after sealing = %d (error %v), want 0", n, err)
	}
	if _, err := ta.svc.VerifyAudit(ctx); err != nil {
		t.Fatalf("VerifyAudit on the sealed log: %v", err)
	}
	tamper(t, ta.authDBPath, "forged.action")
	if _, err := ta.svc.VerifyAudit(ctx); err == nil {
		t.Fatal("VerifyAudit passed on a changed, sealed event")
	}

	// The audit route reports the broken chain.
	var out struct {
		Chain map[string]any `json:"chain"`
	}
	ta.mustCall(http.MethodGet, "/api/v1/audit", ta.tokenOf(alice), nil, http.StatusOK, &out)
	if out.Chain["verified"] != false {
		t.Errorf("the audit route's chain = %v, want verified false", out.Chain)
	}
}

// TestJobIsNotASuperuser checks that the background job's principal can
// do only what errands:job allows.
func TestJobIsNotASuperuser(t *testing.T) {
	t.Parallel()
	ta := newTestApp(t)
	if err := jobAct(t.Context(), ta.svc, "task.occurrence"); err != nil {
		t.Fatalf("the job may not create occurrences: %v", err)
	}
	for _, need := range []auth.Need{
		{Action: "task.paid", Scopes: []string{ScopePay}},
		{Action: "household.delete", Scopes: []string{ScopeAdmin}},
		{Action: "task.list", Scopes: []string{ScopeRead}},
	} {
		if err := ta.svc.Require(t.Context(), jobPrincipal(), need); err == nil {
			t.Errorf("the job principal passed %s", need.Action)
		}
	}
}
