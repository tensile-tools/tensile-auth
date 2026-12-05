package storetest

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	auth "tensile.tools/auth"
)

// TransferStore is a store that persists every sign-in record and
// exports and imports them.
type TransferStore interface {
	EmailStore
	auth.SignupStore
	auth.TransferStore
}

// TransferFactory returns a new, empty store.
type TransferFactory func(t *testing.T) TransferStore

// RunTransfer runs every conformance test for [auth.TransferStore]
// against stores made by newStore.
func RunTransfer(t *testing.T, newStore TransferFactory) {
	t.Helper()
	tests := []struct {
		name string
		fn   func(*testing.T, TransferStore)
	}{
		{"ExportCoversEveryRecord", testExportCoversEveryRecord},
		{"ExportOrdersByteWise", testExportOrdersByteWise},
		{"ExportIsASnapshot", testExportIsASnapshot},
		{"ExportReadsPastOneBatch", testExportReadsPastOneBatch},
		{"ExportStopsAtTheFirstError", testExportStopsAtTheFirstError},
		{"ExportLeavesOutUnclaimedAgents", testExportLeavesOutUnclaimedAgents},
		{"ImportRoundTrips", testImportRoundTrips},
		{"ImportedRecordsWork", testImportedRecordsWork},
		{"ImportIsAllOrNothing", testImportIsAllOrNothing},
		{"MergeSkipsConflictsWhole", testMergeSkipsConflictsWhole},
		{"MergeNeverOverwrites", testMergeNeverOverwrites},
		{"ImportedAgentsNeedAnImportedOwner", testImportedAgentsNeedAnImportedOwner},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.fn(t, newStore(t))
		})
	}
	t.Run("ImportRefusesAStoreThatIsntEmpty", func(t *testing.T) {
		t.Parallel()
		testImportRefusesAStoreThatIsntEmpty(t, newStore)
	})
}

// transferUser returns a user with one of every sign-in record, with
// keys derived from name so users don't collide. Times are whole
// microseconds, which every store keeps.
func transferUser(name string) auth.UserExport {
	u := auth.UserID("usr_" + name)
	at := base.Add(time.Duration(len(name)) * time.Second)
	code := func(i int) [32]byte { return sha256.Sum256([]byte(fmt.Sprint(name, "-code-", i))) }
	return auth.UserExport{
		User: u,
		Email: &auth.EmailRecord{
			Key: name + "@example.com", Address: name + "@Example.com", User: u, CreatedAt: at, VerifiedAt: at.Add(time.Minute),
		},
		Password: &auth.PasswordRecord{User: u, Hash: "$argon2id$v=19$m=19456,t=2,p=1$" + name, Version: 3, ChangedAt: at.Add(time.Hour)},
		Handle:   []byte("handle-" + name),
		Credentials: []auth.CredentialRecord{
			{
				ID: []byte("cred-" + name + "-1"), User: u, Name: "Laptop", SignCount: 7, BackupEligible: true, BackupState: true,
				PRF: true, CreatedAt: at, LastUsedAt: at.Add(2 * time.Hour), CloneWarnedAt: at.Add(3 * time.Hour), Data: []byte(`{"a":1}`),
			},
			{ID: []byte("cred-" + name + "-2"), User: u, Name: "Phone", CreatedAt: at, LastUsedAt: at, Data: []byte(`{"b":2}`)},
		},
		TOTP: &auth.TOTPRecord{
			User: u, Sealed: []byte("sealed-" + name), LastStep: 59_000_000, CreatedAt: at,
			ConfirmedAt: at.Add(time.Minute), DisabledAt: at.Add(time.Hour),
		},
		RecoveryCodes: sortedHashes(code(1), code(2), code(3)),
		Identities: []auth.IdentityRecord{
			{Issuer: "https://accounts.google.com", Subject: "g-" + name, User: u, CreatedAt: at, LastUsedAt: at.Add(time.Hour)},
			{Issuer: "https://github.com", Subject: "gh-" + name, User: u, CreatedAt: at, LastUsedAt: at},
		},
	}
}

func sortedHashes(hs ...[32]byte) [][32]byte {
	slices.SortFunc(hs, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	return hs
}

// transferAgent returns a claimed agent owned by u.
func transferAgent(id string, u auth.UserID) auth.Agent {
	return auth.Agent{
		ID: auth.AgentID(id), Owner: u, Name: "Claude Code", Scopes: []string{"repo:read", "repo:write"},
		CreatedAt: base, ClaimedType: "claude-code", TypeVerified: true, ClaimedAt: base.Add(time.Minute),
	}
}

// seedUser stores u through the store's ordinary methods.
func seedUser(ctx context.Context, t *testing.T, s TransferStore, u *auth.UserExport) {
	t.Helper()
	if u.Email != nil {
		hash := ""
		if u.Password != nil {
			hash = u.Password.Hash
		}
		if err := s.ClaimEmail(ctx, auth.EmailClaim{Record: *u.Email, Hash: hash, At: u.Email.CreatedAt}); err != nil {
			t.Fatalf("ClaimEmail: %v", err)
		}
	}
	if u.Handle != nil {
		if _, err := s.UserHandle(ctx, u.User, u.Handle); err != nil {
			t.Fatalf("UserHandle: %v", err)
		}
	}
	for i := range u.Credentials {
		if err := s.InsertCredential(ctx, u.Credentials[i], false, auth.Event{Kind: auth.EventPasskeyAdded, At: base}); err != nil {
			t.Fatalf("InsertCredential: %v", err)
		}
	}
	if u.TOTP != nil {
		if err := s.PutTOTP(ctx, *u.TOTP); err != nil {
			t.Fatalf("PutTOTP: %v", err)
		}
	}
	if len(u.RecoveryCodes) > 0 {
		if err := s.ReplaceRecoveryCodes(ctx, u.User, u.RecoveryCodes, auth.Event{Kind: auth.EventRecoveryCodesCreated, At: base}); err != nil {
			t.Fatalf("ReplaceRecoveryCodes: %v", err)
		}
	}
	for _, r := range u.Identities {
		if err := s.InsertIdentity(ctx, r, false, auth.Event{Kind: auth.EventIdentityLinked, At: base}); err != nil {
			t.Fatalf("InsertIdentity: %v", err)
		}
	}
}

// exportAll returns every user and agent the store exports.
func exportAll(t *testing.T, s TransferStore) ([]auth.UserExport, []auth.Agent) {
	t.Helper()
	var users []auth.UserExport
	if err := s.ExportUsers(t.Context(), func(u auth.UserExport) error {
		users = append(users, normalizeExport(u))
		return nil
	}); err != nil {
		t.Fatalf("ExportUsers: %v", err)
	}
	var agents []auth.Agent
	if err := s.ExportAgents(t.Context(), func(a auth.Agent) error {
		a.CreatedAt, a.DisabledAt, a.ClaimBy, a.ClaimedAt = a.CreatedAt.UTC(), a.DisabledAt.UTC(), a.ClaimBy.UTC(), a.ClaimedAt.UTC()
		agents = append(agents, a)
		return nil
	}); err != nil {
		t.Fatalf("ExportAgents: %v", err)
	}
	return users, agents
}

// normalizeExport makes u comparable across stores: times in UTC, and
// empty slices nil.
func normalizeExport(u auth.UserExport) auth.UserExport {
	if u.Email != nil {
		e := *u.Email
		e.CreatedAt, e.VerifiedAt = e.CreatedAt.UTC(), e.VerifiedAt.UTC()
		u.Email = &e
	}
	if u.Password != nil {
		p := *u.Password
		p.ChangedAt = p.ChangedAt.UTC()
		u.Password = &p
	}
	if u.TOTP != nil {
		r := *u.TOTP
		r.CreatedAt, r.ConfirmedAt, r.DisabledAt = r.CreatedAt.UTC(), r.ConfirmedAt.UTC(), r.DisabledAt.UTC()
		u.TOTP = &r
	}
	creds := make([]auth.CredentialRecord, 0, len(u.Credentials))
	for i := range u.Credentials {
		c := u.Credentials[i]
		c.CreatedAt, c.LastUsedAt, c.CloneWarnedAt = c.CreatedAt.UTC(), c.LastUsedAt.UTC(), c.CloneWarnedAt.UTC()
		creds = append(creds, c)
	}
	ids := make([]auth.IdentityRecord, 0, len(u.Identities))
	for _, r := range u.Identities {
		r.CreatedAt, r.LastUsedAt = r.CreatedAt.UTC(), r.LastUsedAt.UTC()
		ids = append(ids, r)
	}
	u.Credentials, u.Identities = nilIfEmpty(creds), nilIfEmpty(ids)
	u.RecoveryCodes, u.Handle = nilIfEmpty(u.RecoveryCodes), nilIfEmpty(u.Handle)
	return u
}

func nilIfEmpty[T any](s []T) []T {
	if len(s) == 0 {
		return nil
	}
	return s
}

func checkExports(t *testing.T, got, want []auth.UserExport) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("exported %d users, want %d: %v", len(got), len(want), userIDs(got))
	}
	for i := range want {
		if w := normalizeExport(want[i]); !reflect.DeepEqual(got[i], w) {
			t.Fatalf("user %d:\n got %+v\nwant %+v", i, describe(got[i]), describe(w))
		}
	}
}

// describe dereferences u's pointers for a readable failure.
func describe(u auth.UserExport) string {
	s := fmt.Sprintf("{User:%s Handle:%q Credentials:%+v RecoveryCodes:%d Identities:%+v", u.User, u.Handle, u.Credentials, len(u.RecoveryCodes), u.Identities)
	if u.Email != nil {
		s += fmt.Sprintf(" Email:%+v", *u.Email)
	}
	if u.Password != nil {
		s += fmt.Sprintf(" Password:%+v", *u.Password)
	}
	if u.TOTP != nil {
		s += fmt.Sprintf(" TOTP:%+v", *u.TOTP)
	}
	return s + "}"
}

func userIDs(us []auth.UserExport) []auth.UserID {
	out := make([]auth.UserID, len(us))
	for i := range us {
		out[i] = us[i].User
	}
	return out
}

func importEvent() auth.Event {
	return auth.Event{Kind: auth.EventUsersImported, At: base, Source: "cli"}
}

func testExportCoversEveryRecord(t *testing.T, s TransferStore) {
	full := transferUser("full")
	seedUser(t.Context(), t, s, &full)
	// ClaimEmail stores the first version of a password, set when the
	// address is claimed.
	full.Password.Version, full.Password.ChangedAt = 1, full.Email.CreatedAt
	want := []auth.UserExport{full}
	// A user with only one kind of record each.
	for _, kind := range []string{"email", "handle", "credential", "totp", "recovery", "identity"} {
		u := transferUser("only-" + kind)
		one := auth.UserExport{User: u.User}
		switch kind {
		case "email":
			one.Email = u.Email
			one.Email.VerifiedAt = time.Time{}
		case "handle":
			one.Handle = u.Handle
		case "credential":
			one.Credentials = u.Credentials[1:]
		case "totp":
			one.TOTP = u.TOTP
			one.TOTP.ConfirmedAt, one.TOTP.DisabledAt = time.Time{}, time.Time{}
		case "recovery":
			one.RecoveryCodes = u.RecoveryCodes
		case "identity":
			one.Identities = u.Identities[:1]
		}
		seedUser(t.Context(), t, s, &one)
		want = append(want, one)
	}
	// A user with an agent, but no sign-in record, isn't exported.
	mustInsertAgent(t, s, auth.Agent{ID: "agt_x", Owner: "usr_agent_only", Name: "x", CreatedAt: base})
	slices.SortFunc(want, func(a, b auth.UserExport) int { return bytes.Compare([]byte(a.User), []byte(b.User)) })
	users, _ := exportAll(t, s)
	checkExports(t, users, want)
}

func mustInsertAgent(t *testing.T, s auth.Store, a auth.Agent) {
	t.Helper()
	if err := s.InsertAgent(t.Context(), a, 0, auth.Event{Kind: auth.EventAgentCreated, At: base, User: a.Owner}); err != nil {
		t.Fatalf("InsertAgent: %v", err)
	}
}

func testExportOrdersByteWise(t *testing.T, s TransferStore) {
	// Byte order differs from most collations: "B" < "a" < "aa" < "b".
	in := auth.Import{}
	for _, name := range []string{"b", "aa", "B", "a"} {
		u := transferUser(name)
		// Credentials and identities out of order.
		slices.Reverse(u.Credentials)
		slices.Reverse(u.Identities)
		in.Users = append(in.Users, u)
	}
	in.Agents = []auth.Agent{transferAgent("agt_b", "usr_a"), transferAgent("agt_B", "usr_a"), transferAgent("agt_a", "usr_a")}
	if _, err := s.ImportUsers(t.Context(), in, importEvent()); err != nil {
		t.Fatalf("ImportUsers: %v", err)
	}
	users, agents := exportAll(t, s)
	if got, want := userIDs(users), []auth.UserID{"usr_B", "usr_a", "usr_aa", "usr_b"}; !slices.Equal(got, want) {
		t.Fatalf("users in order %v, want %v", got, want)
	}
	for i := range users {
		u := &users[i]
		if !slices.IsSortedFunc(u.Credentials, func(a, b auth.CredentialRecord) int { return bytes.Compare(a.ID, b.ID) }) {
			t.Fatalf("%s: credentials out of order", u.User)
		}
		if !slices.IsSortedFunc(u.Identities, func(a, b auth.IdentityRecord) int {
			return cmp.Or(strings.Compare(a.Issuer, b.Issuer), strings.Compare(a.Subject, b.Subject))
		}) {
			t.Fatalf("%s: identities out of order", u.User)
		}
		if !slices.IsSortedFunc(u.RecoveryCodes, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) }) {
			t.Fatalf("%s: recovery codes out of order", u.User)
		}
	}
	ids := make([]auth.AgentID, len(agents))
	for i := range agents {
		ids[i] = agents[i].ID
	}
	if want := []auth.AgentID{"agt_B", "agt_a", "agt_b"}; !slices.Equal(ids, want) {
		t.Fatalf("agents in order %v, want %v", ids, want)
	}
}

func testExportIsASnapshot(t *testing.T, s TransferStore) {
	ctx := t.Context()
	for _, name := range []string{"snap-a", "snap-b", "snap-c"} {
		u := transferUser(name)
		seedUser(t.Context(), t, s, &u)
	}
	var seen []auth.UserID
	var b auth.UserExport
	err := s.ExportUsers(ctx, func(u auth.UserExport) error {
		if len(seen) == 0 {
			// Writes while the export runs: a user added after, a user
			// erased, and a record changed.
			late := transferUser("snap-d")
			seedUser(ctx, t, s, &late)
			if err := s.DeleteUserFactors(ctx, "usr_snap-c", auth.Event{Kind: auth.EventFactorsDeleted, At: base}); err != nil {
				return err
			}
			if err := s.DeleteTOTP(ctx, "usr_snap-b", auth.Event{Kind: auth.EventTOTPRemoved, At: base}); err != nil {
				return err
			}
		}
		if u.User == "usr_snap-b" {
			b = u
		}
		seen = append(seen, u.User)
		return nil
	})
	if err != nil {
		t.Fatalf("ExportUsers: %v", err)
	}
	if want := []auth.UserID{"usr_snap-a", "usr_snap-b", "usr_snap-c"}; !slices.Equal(seen, want) {
		t.Fatalf("the export saw %v, want the snapshot %v", seen, want)
	}
	if b.TOTP == nil {
		t.Fatal("the export saw a TOTP factor deleted after it began")
	}
	users, _ := exportAll(t, s)
	if got := userIDs(users); !slices.Equal(got, []auth.UserID{"usr_snap-a", "usr_snap-b", "usr_snap-d"}) {
		t.Fatalf("a later export saw %v", got)
	}
}

// testExportReadsPastOneBatch exports more users than a store reads at
// once.
func testExportReadsPastOneBatch(t *testing.T, s TransferStore) {
	const n = 1201
	in := auth.Import{}
	for i := range n {
		u := auth.UserID(fmt.Sprintf("usr_%04d", i))
		in.Users = append(in.Users, auth.UserExport{User: u, Identities: []auth.IdentityRecord{
			{Issuer: "https://example.com", Subject: string(u), User: u, CreatedAt: base, LastUsedAt: base},
		}})
	}
	if _, err := s.ImportUsers(t.Context(), in, importEvent()); err != nil {
		t.Fatalf("ImportUsers: %v", err)
	}
	users, _ := exportAll(t, s)
	checkExports(t, users, in.Users)
}

func testExportStopsAtTheFirstError(t *testing.T, s TransferStore) {
	for _, name := range []string{"stop-a", "stop-b"} {
		u := transferUser(name)
		seedUser(t.Context(), t, s, &u)
	}
	stop := errors.New("stop")
	calls := 0
	err := s.ExportUsers(t.Context(), func(auth.UserExport) error {
		calls++
		return stop
	})
	if !errors.Is(err, stop) || calls != 1 {
		t.Fatalf("ExportUsers: err = %v after %d calls, want the callback's error after 1", err, calls)
	}
	mustInsertAgent(t, s, transferAgent("agt_stop", "usr_stop-a"))
	if err := s.ExportAgents(t.Context(), func(auth.Agent) error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("ExportAgents: err = %v, want the callback's error", err)
	}
}

func testExportLeavesOutUnclaimedAgents(t *testing.T, s TransferStore) {
	sg := newSignup()
	if err := s.InsertSignup(t.Context(), sg.agent, sg.claim, sg.rec, 10, auth.Event{Kind: auth.EventAgentRegistered, At: base}); err != nil {
		t.Fatalf("InsertSignup: %v", err)
	}
	claimed := transferAgent("agt_claimed", "usr_owner")
	disabled := transferAgent("agt_disabled", "usr_owner")
	disabled.DisabledAt = base.Add(time.Hour)
	in := auth.Import{Users: []auth.UserExport{transferUser("owner")}, Agents: []auth.Agent{claimed, disabled}}
	if _, err := s.ImportUsers(t.Context(), in, importEvent()); err != nil {
		t.Fatalf("ImportUsers: %v", err)
	}
	_, agents := exportAll(t, s)
	if !reflect.DeepEqual(agents, []auth.Agent{claimed, disabled}) {
		t.Fatalf("exported agents %+v, want the claimed ones %+v", agents, []auth.Agent{claimed, disabled})
	}
}

func testImportRoundTrips(t *testing.T, s TransferStore) {
	in := auth.Import{Users: []auth.UserExport{transferUser("round-a"), transferUser("round-b")}}
	sparse := auth.UserExport{User: "usr_round-c", Identities: transferUser("round-c").Identities[:1]}
	invalid := transferUser("round-d")
	invalid.Password.Hash = auth.PasswordInvalid
	invalid.TOTP.DisabledAt = time.Time{}
	in.Users = append(in.Users, sparse, invalid)
	in.Agents = []auth.Agent{transferAgent("agt_round", "usr_round-a")}
	res, err := s.ImportUsers(t.Context(), in, importEvent())
	if err != nil {
		t.Fatalf("ImportUsers: %v", err)
	}
	if res.Users != 4 || res.Agents != 1 || len(res.Skipped) != 0 {
		t.Fatalf("ImportUsers = %+v, want 4 users and 1 agent", res)
	}
	users, agents := exportAll(t, s)
	checkExports(t, users, in.Users)
	if !reflect.DeepEqual(agents, in.Agents) {
		t.Fatalf("agents %+v, want %+v", agents, in.Agents)
	}
	evs, err := s.ListEvents(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventUsersImported}, Limit: 10})
	if err != nil || len(evs) != 1 || evs[0].Count != 4 || evs[0].Source != "cli" {
		t.Fatalf("events %+v, %v; want one users_imported with Count 4", evs, err)
	}
}

func testImportedRecordsWork(t *testing.T, s TransferStore) {
	ctx := t.Context()
	u := transferUser("works")
	in := auth.Import{Users: []auth.UserExport{u}, Agents: []auth.Agent{transferAgent("agt_works", u.User)}}
	if _, err := s.ImportUsers(ctx, in, importEvent()); err != nil {
		t.Fatalf("ImportUsers: %v", err)
	}
	checkImportedLookups(t, s, &u)
	checkImportedRefusals(t, s, &u)
}

// checkImportedLookups checks that the store's lookups find each
// imported record.
func checkImportedLookups(t *testing.T, s TransferStore, u *auth.UserExport) {
	t.Helper()
	ctx := t.Context()
	if rec, pw, err := s.PasswordByEmail(ctx, u.Email.Key); err != nil || rec.User != u.User || pw.Hash != u.Password.Hash || pw.Version != u.Password.Version {
		t.Fatalf("PasswordByEmail = %+v, %+v, %v", rec, pw, err)
	}
	if got, err := s.UserByHandle(ctx, u.Handle); err != nil || got != u.User {
		t.Fatalf("UserByHandle = %s, %v", got, err)
	}
	if c, err := s.CredentialByID(ctx, u.Credentials[0].ID); err != nil || c.User != u.User || c.SignCount != 7 {
		t.Fatalf("CredentialByID = %+v, %v", c, err)
	}
	checkImportedFactors(t, s, u)
}

// checkImportedFactors checks the imported recovery codes, TOTP factor,
// identity, and agent.
func checkImportedFactors(t *testing.T, s TransferStore, u *auth.UserExport) {
	t.Helper()
	ctx := t.Context()
	if got, err := s.RecoveryCodeOwner(ctx, u.RecoveryCodes[0]); err != nil || got != u.User {
		t.Fatalf("RecoveryCodeOwner = %s, %v", got, err)
	}
	if f, err := s.TOTP(ctx, u.User); err != nil || f.LastStep != u.TOTP.LastStep || !bytes.Equal(f.Sealed, u.TOTP.Sealed) {
		t.Fatalf("TOTP = %+v, %v", f, err)
	}
	if r, err := s.IdentityByKey(ctx, u.Identities[1].Issuer, u.Identities[1].Subject); err != nil || r.User != u.User {
		t.Fatalf("IdentityByKey = %+v, %v", r, err)
	}
	if a, err := s.Agent(ctx, "agt_works"); err != nil || a.Owner != u.User || !a.TypeVerified || a.ClaimedType != "claude-code" {
		t.Fatalf("Agent = %+v, %v", a, err)
	}
}

// checkImportedRefusals checks that an imported TOTP step and recovery
// codes refuse what they refused before.
func checkImportedRefusals(t *testing.T, s TransferStore, u *auth.UserExport) {
	t.Helper()
	ctx := t.Context()
	// The imported TOTP step only advances.
	if err := s.AdvanceTOTP(ctx, u.User, u.TOTP.LastStep, base, nil, nil); !errors.Is(err, auth.ErrConflict) {
		t.Fatalf("AdvanceTOTP at the imported step: err = %v, want ErrConflict", err)
	}
	// A spent code works once after the import.
	if _, _, err := s.ConsumeRecoveryCode(ctx, u.RecoveryCodes[0], auth.Event{Kind: auth.EventRecoveryCodeUsed, At: base}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ConsumeRecoveryCode(ctx, u.RecoveryCodes[0], auth.Event{Kind: auth.EventRecoveryCodeUsed, At: base}); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("a second use: err = %v, want ErrNotFound", err)
	}
}

// testImportRefusesAStoreThatIsntEmpty needs a fresh store for each kind
// of record.
func testImportRefusesAStoreThatIsntEmpty(t *testing.T, newStore TransferFactory) {
	// Agents don't count.
	s := newStore(t)
	mustInsertAgent(t, s, auth.Agent{ID: "agt_present", Owner: "usr_present", Name: "x", CreatedAt: base})
	if _, err := s.ImportUsers(t.Context(), auth.Import{Users: []auth.UserExport{transferUser("fresh")}}, importEvent()); err != nil {
		t.Fatalf("ImportUsers into a store with only an agent: %v", err)
	}
	for _, kind := range []string{"email", "handle", "credential", "totp", "recovery", "identity", "imported"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			checkRefusedWith(t, newStore(t), kind)
		})
	}
}

// checkRefusedWith stores one kind of record in s, then checks that an
// import refuses s and changes nothing.
func checkRefusedWith(t *testing.T, s TransferStore, kind string) {
	t.Helper()
	u := transferUser("present-" + kind)
	one := auth.UserExport{User: u.User}
	switch kind {
	case "email":
		one.Email, one.Password = u.Email, u.Password
	case "handle":
		one.Handle = u.Handle
	case "credential":
		one.Credentials = u.Credentials
	case "totp":
		one.TOTP = u.TOTP
	case "recovery":
		one.RecoveryCodes = u.RecoveryCodes
	case "identity":
		one.Identities = u.Identities
	}
	wantEvents := 0
	if kind == "imported" {
		if _, err := s.ImportUsers(t.Context(), auth.Import{Users: []auth.UserExport{u}}, importEvent()); err != nil {
			t.Fatal(err)
		}
		wantEvents = 1
	} else {
		seedUser(t.Context(), t, s, &one)
	}
	before, _ := exportAll(t, s)
	_, err := s.ImportUsers(t.Context(), auth.Import{Users: []auth.UserExport{transferUser("second")}}, importEvent())
	if !errors.Is(err, auth.ErrTargetNotEmpty) {
		t.Fatalf("ImportUsers into a store with a %s: err = %v, want ErrTargetNotEmpty", kind, err)
	}
	if after, _ := exportAll(t, s); !reflect.DeepEqual(after, before) {
		t.Fatal("a refused import changed the store")
	}
	evs, err := s.ListEvents(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventUsersImported}, Limit: 10})
	if err != nil || len(evs) != wantEvents {
		t.Fatalf("users_imported events %+v, %v; want %d", evs, err, wantEvents)
	}
}

func testImportIsAllOrNothing(t *testing.T, s TransferStore) {
	ctx := t.Context()
	a, b := transferUser("all-a"), transferUser("all-b")
	// Every kind of key that two users in one file can share.
	dup := map[string]func(*auth.UserExport){
		auth.ConflictUser:         func(u *auth.UserExport) { *u = a },
		auth.ConflictEmail:        func(u *auth.UserExport) { u.Email.Key = a.Email.Key },
		auth.ConflictHandle:       func(u *auth.UserExport) { u.Handle = a.Handle },
		auth.ConflictCredential:   func(u *auth.UserExport) { u.Credentials[1].ID = a.Credentials[0].ID },
		auth.ConflictRecoveryCode: func(u *auth.UserExport) { u.RecoveryCodes[2] = a.RecoveryCodes[0] },
		auth.ConflictIdentity:     func(u *auth.UserExport) { u.Identities[1].Subject = a.Identities[1].Subject },
		auth.ConflictAgent:        func(*auth.UserExport) {},
	}
	for record, change := range dup {
		bb := transferUser("all-b")
		change(&bb)
		in := auth.Import{Users: []auth.UserExport{a, bb}, Agents: []auth.Agent{transferAgent("agt_all", a.User)}}
		if record == auth.ConflictAgent {
			in.Agents = append(in.Agents, transferAgent("agt_all", b.User))
		}
		res, err := s.ImportUsers(ctx, in, importEvent())
		if !errors.Is(err, auth.ErrImportConflict) {
			t.Fatalf("%s: err = %v, want ErrImportConflict", record, err)
		}
		if len(res.Skipped) != 1 || res.Skipped[0].Record != record {
			t.Fatalf("%s: conflicts %+v", record, res.Skipped)
		}
		if users, agents := exportAll(t, s); len(users) != 0 || len(agents) != 0 {
			t.Fatalf("%s: a refused import stored %v and %d agents", record, userIDs(users), len(agents))
		}
	}
	evs, err := s.ListEvents(ctx, auth.EventFilter{Kinds: []auth.EventKind{auth.EventUsersImported}, Limit: 10})
	if err != nil || len(evs) != 0 {
		t.Fatalf("refused imports recorded %+v, %v", evs, err)
	}
	if _, err := s.ImportUsers(ctx, auth.Import{Users: []auth.UserExport{a, b}}, importEvent()); err != nil {
		t.Fatalf("ImportUsers after the refusals: %v", err)
	}
}

func testMergeSkipsConflictsWhole(t *testing.T, s TransferStore) {
	ctx := t.Context()
	held := transferUser("held")
	if _, err := s.ImportUsers(ctx, auth.Import{Users: []auth.UserExport{held}, Agents: []auth.Agent{transferAgent("agt_held", held.User)}}, importEvent()); err != nil {
		t.Fatal(err)
	}
	conflicting := map[string]func(*auth.UserExport){
		auth.ConflictUser:         func(u *auth.UserExport) { u.User = held.User },
		auth.ConflictEmail:        func(u *auth.UserExport) { u.Email.Key = held.Email.Key },
		auth.ConflictHandle:       func(u *auth.UserExport) { u.Handle = held.Handle },
		auth.ConflictCredential:   func(u *auth.UserExport) { u.Credentials[1].ID = held.Credentials[0].ID },
		auth.ConflictRecoveryCode: func(u *auth.UserExport) { u.RecoveryCodes[1] = held.RecoveryCodes[2] },
		auth.ConflictIdentity:     func(u *auth.UserExport) { u.Identities[0].Subject = held.Identities[0].Subject },
	}
	in := auth.Import{Merge: true}
	want := map[auth.UserID]string{}
	for _, record := range slices.Sorted(maps.Keys(conflicting)) {
		u := transferUser("merge-" + record)
		conflicting[record](&u)
		setUser(&u, u.User)
		in.Users = append(in.Users, u)
		want[u.User] = record
	}
	clean := transferUser("merge-clean")
	in.Users = append(in.Users, clean)
	in.Agents = []auth.Agent{transferAgent("agt_held", clean.User), transferAgent("agt_new", clean.User)}
	res, err := s.ImportUsers(ctx, in, importEvent())
	if err != nil {
		t.Fatalf("ImportUsers with Merge: %v", err)
	}
	if res.Users != 1 || res.Agents != 1 {
		t.Fatalf("stored %d users and %d agents, want 1 and 1", res.Users, res.Agents)
	}
	got := map[auth.UserID]string{}
	agentSkipped := false
	for _, c := range res.Skipped {
		switch {
		case c.Agent == "agt_held" && c.Record == auth.ConflictAgent:
			agentSkipped = true
		case c.User != "":
			if _, dup := got[c.User]; !dup {
				got[c.User] = c.Record
			}
		}
	}
	if !agentSkipped || !reflect.DeepEqual(got, want) {
		t.Fatalf("skipped %+v, want %v and agt_held", res.Skipped, want)
	}
	users, _ := exportAll(t, s)
	if ids := userIDs(users); !slices.Equal(ids, []auth.UserID{held.User, clean.User}) && !slices.Equal(ids, []auth.UserID{clean.User, held.User}) {
		t.Fatalf("after the merge the store has %v, want only %s and %s", ids, held.User, clean.User)
	}
}

// setUser points every record of u at id.
func setUser(u *auth.UserExport, id auth.UserID) {
	u.User = id
	if u.Email != nil {
		u.Email.User = id
	}
	if u.Password != nil {
		u.Password.User = id
	}
	if u.TOTP != nil {
		u.TOTP.User = id
	}
	for i := range u.Credentials {
		u.Credentials[i].User = id
	}
	for i := range u.Identities {
		u.Identities[i].User = id
	}
}

func testMergeNeverOverwrites(t *testing.T, s TransferStore) {
	ctx := t.Context()
	held := transferUser("keep")
	if _, err := s.ImportUsers(ctx, auth.Import{Users: []auth.UserExport{held}}, importEvent()); err != nil {
		t.Fatal(err)
	}
	before, _ := exportAll(t, s)
	// The same user with every record changed.
	changed := transferUser("keep")
	changed.Password.Hash = "$argon2id$v=19$m=19456,t=2,p=1$attacker"
	changed.Email.Key = "attacker@example.com"
	changed.TOTP.Sealed = []byte("attacker")
	changed.Credentials = append(changed.Credentials, auth.CredentialRecord{ID: []byte("attacker"), User: held.User, CreatedAt: base, LastUsedAt: base, Data: []byte("{}")})
	res, err := s.ImportUsers(ctx, auth.Import{Users: []auth.UserExport{changed}, Merge: true}, importEvent())
	if err != nil || res.Users != 0 || len(res.Skipped) == 0 {
		t.Fatalf("ImportUsers = %+v, %v; want the user skipped", res, err)
	}
	if after, _ := exportAll(t, s); !reflect.DeepEqual(after, before) {
		t.Fatalf("a merge changed a stored user:\n got %v\nwant %v", describe(after[0]), describe(before[0]))
	}
	if _, err := s.CredentialByID(ctx, []byte("attacker")); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("a merge attached a credential to an existing user: %v", err)
	}
}

// testImportedAgentsNeedAnImportedOwner checks that an import never
// attaches an agent to a user it didn't store: one missing from the
// import, one that existed before it, or one it skipped.
func testImportedAgentsNeedAnImportedOwner(t *testing.T, s TransferStore) {
	ctx := t.Context()
	stranger := transferAgent("agt_stranger", "usr_nobody")
	res, err := s.ImportUsers(ctx, auth.Import{Users: []auth.UserExport{transferUser("own")}, Agents: []auth.Agent{stranger}}, importEvent())
	if !errors.Is(err, auth.ErrImportConflict) || len(res.Skipped) != 1 || res.Skipped[0].Record != auth.ConflictOwner {
		t.Fatalf("an agent whose owner isn't imported: %+v, %v; want ErrImportConflict with an owner conflict", res, err)
	}
	if users, agents := exportAll(t, s); len(users) != 0 || len(agents) != 0 {
		t.Fatal("a refused import stored records")
	}
	victim := transferUser("victim")
	if _, err = s.ImportUsers(ctx, auth.Import{Users: []auth.UserExport{victim}}, importEvent()); err != nil {
		t.Fatal(err)
	}
	// With Merge: an agent for the user who existed, an agent for a user
	// the import skips, and an agent for a user the import stores.
	again := transferUser("victim")
	fresh := transferUser("fresh")
	in := auth.Import{Merge: true, Users: []auth.UserExport{again, fresh}, Agents: []auth.Agent{
		transferAgent("agt_existing", victim.User), transferAgent("agt_skipped", again.User),
		transferAgent("agt_missing", "usr_nobody"), transferAgent("agt_fresh", fresh.User),
	}}
	res, err = s.ImportUsers(ctx, in, importEvent())
	if err != nil || res.Agents != 1 {
		t.Fatalf("ImportUsers with Merge = %+v, %v; want only agt_fresh stored", res, err)
	}
	checkOwnerSkips(t, s, res.Skipped)
	if a, err := s.Agent(ctx, "agt_fresh"); err != nil || a.Owner != fresh.User {
		t.Fatalf("agt_fresh = %+v, %v", a, err)
	}
}

// checkOwnerSkips checks that agents for users the import didn't store
// were skipped for their owner, and not stored.
func checkOwnerSkips(t *testing.T, s TransferStore, conflicts []auth.ImportConflict) {
	t.Helper()
	ctx := t.Context()
	skipped := map[auth.AgentID]string{}
	for _, c := range conflicts {
		if c.Agent != "" {
			skipped[c.Agent] = c.Record
		}
	}
	for _, id := range []auth.AgentID{"agt_existing", "agt_skipped", "agt_missing"} {
		if skipped[id] != auth.ConflictOwner {
			t.Errorf("%s: skipped as %q, want %q", id, skipped[id], auth.ConflictOwner)
		}
		if _, err := s.Agent(ctx, id); !errors.Is(err, auth.ErrNotFound) {
			t.Errorf("%s was attached to a user the import didn't store: %v", id, err)
		}
	}
}
