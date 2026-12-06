package authexport_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authexport"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/totp"
)

var t1 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

// phc is a valid Argon2id PHC string at the OWASP minimum.
const phc = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// secretBytes is the TOTP secret of the simple users.
var secretBytes = []byte("12345678901234567890")

// credentialData encodes a credential as the passkey package stores it.
func credentialData(t *testing.T, id []byte) []byte {
	t.Helper()
	b, err := json.Marshal(webauthn.Credential{
		ID: id, PublicKey: append([]byte("cose-"), id...), Transport: []protocol.AuthenticatorTransport{"internal", "hybrid"},
		Authenticator: webauthn.Authenticator{AAGUID: bytes.Repeat([]byte{7}, 16), SignCount: 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// simpleUser has one of every record, stored without the flows.
func simpleUser(t *testing.T, name string, keys totp.Keyring) auth.UserExport {
	t.Helper()
	u := auth.UserID("usr_" + name)
	sealed, err := totp.SealSecret(keys, u, secretBytes)
	if err != nil {
		t.Fatal(err)
	}
	credID := []byte("cred-" + name)
	return auth.UserExport{
		User:     u,
		Email:    &auth.EmailRecord{Key: name + "@example.com", Address: name + "@Example.com", User: u, CreatedAt: t1, VerifiedAt: t1},
		Password: &auth.PasswordRecord{User: u, Hash: phc, Version: 2, ChangedAt: t1},
		Handle:   []byte("handle-" + name),
		Credentials: []auth.CredentialRecord{{
			ID: credID, User: u, Name: "Laptop", SignCount: 3, BackupEligible: true, CreatedAt: t1, LastUsedAt: t1,
			Data: credentialData(t, credID),
		}},
		TOTP:          &auth.TOTPRecord{User: u, Sealed: sealed, LastStep: 100, CreatedAt: t1, ConfirmedAt: t1},
		RecoveryCodes: [][32]byte{sha256.Sum256([]byte(name))},
		Identities:    []auth.IdentityRecord{{Issuer: "https://github.com", Subject: "gh-" + name, User: u, CreatedAt: t1, LastUsedAt: t1}},
	}
}

// simpleStore returns a memstore with users alice and bob, and an agent.
func simpleStore(t *testing.T, keys totp.Keyring) *memstore.Store {
	t.Helper()
	st := memstore.New()
	in := auth.Import{
		Users:  []auth.UserExport{simpleUser(t, "alice", keys), simpleUser(t, "bob", keys)},
		Agents: []auth.Agent{{ID: "agt_1", Owner: "usr_alice", Name: "Claude Code", Scopes: []string{"repo"}, CreatedAt: t1, ClaimedAt: t1}},
	}
	if _, err := st.ImportUsers(t.Context(), in, auth.Event{Kind: auth.EventUsersImported, At: t1}); err != nil {
		t.Fatal(err)
	}
	return st
}

// simpleExport returns the plaintext of simpleStore's export.
func simpleExport(t *testing.T) []byte {
	t.Helper()
	keys := keyring(t, "a")
	id, r := recipient(t)
	_, plain := export(t, simpleStore(t, keys), authexport.Options{Recipients: []age.Recipient{r}, TOTPKeys: keys, RPID: rp.ID}, id)
	return plain
}

// importPlain encrypts plain and imports it into st.
func importPlain(t *testing.T, st Store, plain []byte, o authexport.ImportOptions) (authexport.ImportReport, error) {
	t.Helper()
	id, r := recipient(t)
	o.Identities = []age.Identity{id}
	if o.TOTPKeys.Primary == "" {
		o.TOTPKeys = keyring(t, "b")
	}
	if o.RPID == "" {
		o.RPID = rp.ID
	}
	return authexport.Import(t.Context(), st, bytes.NewReader(encrypt(t, plain, r)), o)
}

// edit changes the decoded lines of plain with fn and encodes them again.
func edit(t *testing.T, plain []byte, fn func([]map[string]any) []map[string]any) []byte {
	t.Helper()
	var lines []map[string]any
	for _, l := range bytes.Split(bytes.TrimSuffix(plain, []byte("\n")), []byte("\n")) {
		var m map[string]any
		if err := json.Unmarshal(l, &m); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, m)
	}
	var out bytes.Buffer
	for _, m := range fn(lines) {
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(append(b, '\n'))
	}
	return out.Bytes()
}

// usersOf returns the users st exports.
func usersOf(t *testing.T, st Store) []auth.UserID {
	t.Helper()
	var out []auth.UserID
	if err := st.ExportUsers(t.Context(), func(u auth.UserExport) error {
		out = append(out, u.User)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// refused checks that an import of plain into an empty store fails with
// want and stores nothing.
func refused(t *testing.T, plain []byte, o authexport.ImportOptions, want error) {
	t.Helper()
	st := memstore.New()
	_, err := importPlain(t, st, plain, o)
	if !errors.Is(err, want) {
		t.Fatalf("Import: err = %v, want %v", err, want)
	}
	if users := usersOf(t, st); len(users) != 0 {
		t.Fatalf("a refused import stored %v", users)
	}
	evs, err := st.ListEvents(t.Context(), auth.EventFilter{Kinds: []auth.EventKind{auth.EventUsersImported}, Limit: 10})
	if err != nil || len(evs) != 0 {
		t.Fatalf("a refused import recorded %+v, %v", evs, err)
	}
}

func TestExportRefusesWithoutARecipient(t *testing.T) {
	t.Parallel()
	keys := keyring(t, "a")
	st := simpleStore(t, keys)
	var out bytes.Buffer
	if _, err := authexport.Export(t.Context(), st, &out, authexport.Options{TOTPKeys: keys}); !errors.Is(err, authexport.ErrNoRecipient) {
		t.Fatalf("Export without a recipient: err = %v, want ErrNoRecipient", err)
	}
	if out.Len() != 0 {
		t.Fatalf("a refused export wrote %d bytes", out.Len())
	}
}

// wrapped hides a recipient's type and labels, as a caller's own
// wrapper type would.
type wrapped struct{ age.Recipient }

func TestExportRefusesRecipientsThatArentPostQuantum(t *testing.T) {
	t.Parallel()
	keys := keyring(t, "a")
	classic, err := age.GenerateX25519Identity() //nolint:staticcheck // SA1019: the test needs a classic key to refuse
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	sshRecipient, err := agessh.NewEd25519Recipient(sshPub) //nolint:staticcheck // SA1019: the test needs a classic key to refuse
	if err != nil {
		t.Fatal(err)
	}
	_, pq := recipient(t)
	cases := map[string][]age.Recipient{
		"classic X25519 alone":           {classic.Recipient()},
		"classic X25519 beside a hybrid": {pq, classic.Recipient()},
		"classic X25519 in a wrapper":    {wrapped{classic.Recipient()}},
		"a hybrid in a wrapper":          {wrapped{pq}},
		"SSH Ed25519":                    {sshRecipient},
	}
	for name, rs := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := simpleStore(t, keys)
			var out bytes.Buffer
			o := authexport.Options{Recipients: rs, TOTPKeys: keys}
			if _, err := authexport.Export(t.Context(), st, &out, o); !errors.Is(err, authexport.ErrClassicRecipient) {
				t.Fatalf("Export: err = %v, want ErrClassicRecipient", err)
			}
			if out.Len() != 0 {
				t.Fatalf("a refused export wrote %d bytes", out.Len())
			}
		})
	}
}

func TestExportIsAlwaysEncrypted(t *testing.T) {
	t.Parallel()
	keys := keyring(t, "a")
	st := simpleStore(t, keys)
	id, r := recipient(t)
	cipher, plain := export(t, st, authexport.Options{Recipients: []age.Recipient{r}, TOTPKeys: keys}, id)
	if !bytes.HasPrefix(cipher, []byte("age-encryption.org/v1\n")) {
		t.Fatal("the export isn't an age file")
	}
	for _, s := range []string{phc, "alice@example.com", "usr_alice", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "cred-alice"} {
		if bytes.Contains(cipher, []byte(s)) {
			t.Fatalf("%q is in the file in the clear", s)
		}
	}
	if !bytes.Contains(plain, []byte("alice@example.com")) {
		t.Fatal("the plaintext lacks the address")
	}
	// A generated passphrase has 128 bits, and stock age opens the file.
	phrase, pr, err := authexport.NewPassphrase()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(strings.ReplaceAll(phrase, "-", "")); n != 26 {
		t.Fatalf("passphrase %q has %d characters, want 26 for 128 bits", phrase, n)
	}
	if other, _, perr := authexport.NewPassphrase(); perr != nil || other == phrase {
		t.Fatalf("a second passphrase: %q, %v", other, perr)
	}
	pid, err := age.NewScryptIdentity(phrase)
	if err != nil {
		t.Fatal(err)
	}
	export(t, st, authexport.Options{Recipients: []age.Recipient{pr}, TOTPKeys: keys}, pid)
}

func TestExportNeverOverwritesAFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "out.jsonl.age")
	f, err := authexport.CreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, werr := f.WriteString("first"); werr != nil {
		t.Fatal(werr)
	}
	if cerr := f.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v; want 0600", info.Mode().Perm(), err)
	}
	if _, err := authexport.CreateFile(path); !errors.Is(err, authexport.ErrFileExists) {
		t.Fatalf("CreateFile on an existing file: err = %v, want ErrFileExists", err)
	}
	if b, rerr := os.ReadFile(path); rerr != nil || string(b) != "first" {
		t.Fatalf("the existing file changed to %q, %v", b, rerr)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := authexport.CreateFile(link); !errors.Is(err, authexport.ErrFileExists) && !errors.Is(err, fs.ErrExist) {
		t.Fatalf("CreateFile through a symlink: err = %v", err)
	}
}

func TestExportRefusesTOTPSecretsThatDontOpen(t *testing.T) {
	t.Parallel()
	keys := keyring(t, "a")
	st := simpleStore(t, keys)
	id, r := recipient(t)
	for name, wrong := range map[string]totp.Keyring{"missing": {}, "wrong": keyring(t, "a")} {
		var out bytes.Buffer
		_, err := authexport.Export(t.Context(), st, &out, authexport.Options{Recipients: []age.Recipient{r}, TOTPKeys: wrong})
		if !errors.Is(err, authexport.ErrTOTPKeys) {
			t.Fatalf("%s key ring: err = %v, want ErrTOTPKeys", name, err)
		}
		if name == "wrong" && !strings.Contains(err.Error(), "2 TOTP secrets") {
			t.Fatalf("the error doesn't say how many: %v", err)
		}
		if _, err := authexport.Import(t.Context(), memstore.New(), &out, authexport.ImportOptions{Identities: []age.Identity{id}, TOTPKeys: keys}); err == nil {
			t.Fatalf("%s key ring: the incomplete output imports", name)
		}
	}
	_, plain := export(t, st, authexport.Options{Recipients: []age.Recipient{r}, SkipTOTP: true}, id)
	if bytes.Contains(plain, []byte(`"totp":{`)) || !bytes.Contains(plain, []byte(`"totp":0`)) {
		t.Fatalf("SkipTOTP exported a factor: %s", plain)
	}
}

// eventStore records whether export_started was stored before each
// write, and can fail RecordEvent.
type eventStore struct {
	*memstore.Store
	fail bool
}

func (s *eventStore) RecordEvent(ctx context.Context, ev auth.Event) error {
	if s.fail {
		return errors.New("audit log down")
	}
	return s.Store.RecordEvent(ctx, ev)
}

// checkedWriter fails the test when a byte is written before check
// passes.
type checkedWriter struct {
	t     *testing.T
	check func() bool
	buf   bytes.Buffer
}

func (w *checkedWriter) Write(p []byte) (int, error) {
	if !w.check() {
		w.t.Error("a byte was written before export_started was recorded")
	}
	return w.buf.Write(p)
}

func TestExportIsAudited(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	keys := keyring(t, "a")
	st := &eventStore{Store: simpleStore(t, keys)}
	_, r := recipient(t)
	o := authexport.Options{Recipients: []age.Recipient{r}, TOTPKeys: keys, Source: "cli"}
	started := func() bool {
		evs, err := st.ListEvents(ctx, auth.EventFilter{Kinds: []auth.EventKind{auth.EventExportStarted}, Limit: 10})
		return err == nil && len(evs) == 1
	}
	w := &checkedWriter{t: t, check: started}
	if _, err := authexport.Export(ctx, st, w, o); err != nil {
		t.Fatal(err)
	}
	evs, err := st.ListEvents(ctx, auth.EventFilter{Kinds: []auth.EventKind{auth.EventExportStarted, auth.EventUsersExported}, Limit: 10})
	if err != nil || len(evs) != 2 || evs[1].Kind != auth.EventUsersExported || evs[1].Count != 2 {
		t.Fatalf("events %+v, %v; want export_started, then users_exported with Count 2", evs, err)
	}
	for _, ev := range evs {
		if ev.Source != "cli" || len(ev.Detail) != 16 || strings.Contains(ev.Detail, "age1") {
			t.Fatalf("event %+v: want Source cli and a 16-digit fingerprint in Detail", ev)
		}
	}
	// When export_started can't be recorded, nothing is written.
	st.fail = true
	var out bytes.Buffer
	if _, err := authexport.Export(ctx, st, &out, o); err == nil || out.Len() != 0 {
		t.Fatalf("Export with the audit log down: err = %v and %d bytes, want an error and none", err, out.Len())
	}
}

func TestExportLeavesOutSessionsAndTokens(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	keys := keyring(t, "a")
	st := simpleStore(t, keys)
	svc, err := auth.New(st, auth.WithClock(func() time.Time { return t1 }))
	if err != nil {
		t.Fatal(err)
	}
	tok, who, err := svc.StartSession(ctx, "usr_alice", auth.StartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// An unconfirmed TOTP factor alone, and an unclaimed agent.
	if err := st.PutTOTP(ctx, auth.TOTPRecord{User: "usr_pending", Sealed: []byte("x"), CreatedAt: t1}); err != nil {
		t.Fatal(err)
	}
	unclaimed := auth.Agent{ID: "agt_unclaimed", Name: "x", CreatedAt: t1, ClaimBy: t1.Add(time.Hour)}
	if err := st.InsertSignup(ctx, unclaimed, auth.SignupClaim{CodeHash: [32]byte{9}, PickupHash: [32]byte{8}},
		auth.SessionRecord{
			ID: "ses_u", Kind: auth.SessionAgent, Agent: unclaimed.ID, Depth: 1, CreatedAt: t1, LastSeenAt: t1,
			IdleTimeout: time.Hour, ExpiresAt: t1.Add(time.Hour), CurrentHash: [32]byte{7},
		}, 10, auth.Event{Kind: auth.EventAgentRegistered, At: t1}); err != nil {
		t.Fatal(err)
	}
	id, r := recipient(t)
	_, plain := export(t, st, authexport.Options{Recipients: []age.Recipient{r}, TOTPKeys: keys}, id)
	for _, s := range []string{string(who.Session), tok.Reveal(), "usr_pending", "agt_unclaimed", "ses_u", "users_imported"} {
		if bytes.Contains(plain, []byte(s)) {
			t.Fatalf("the export holds %q", s)
		}
	}
}

func TestImportRefusesATargetThatIsntEmpty(t *testing.T) {
	t.Parallel()
	plain := simpleExport(t)
	st := memstore.New()
	if _, err := importPlain(t, st, plain, authexport.ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	more := edit(t, plain, func(ls []map[string]any) []map[string]any {
		carol := map[string]any{
			"type": "user", "id": "usr_carol",
			"email":    map[string]any{"key": "carol@example.com", "address": "carol@example.com", "created_at": "2026-12-01T09:00:00Z"},
			"password": map[string]any{"hash": phc, "version": 1, "changed_at": "2026-12-01T09:00:00Z"},
		}
		end := ls[len(ls)-1]
		end["users"], end["emails"], end["passwords"] = 3, 3, 3
		return append(append([]map[string]any{ls[0], carol}, ls[1:len(ls)-1]...), end)
	})
	for _, o := range []authexport.ImportOptions{{}, {DryRun: true}} {
		if _, err := importPlain(t, st, more, o); !errors.Is(err, auth.ErrTargetNotEmpty) {
			t.Fatalf("Import %+v into a store with users: err = %v, want ErrTargetNotEmpty", o, err)
		}
	}
	if users := usersOf(t, st); len(users) != 2 {
		t.Fatalf("a refused import changed the store: %v", users)
	}
	// A merge stores carol and skips the users and agent that exist.
	rep, err := importPlain(t, st, more, authexport.ImportOptions{Merge: true})
	if err != nil || rep.Stored.Users != 1 || rep.Stored.Agents != 0 || len(rep.Stored.Skipped) != 3 {
		t.Fatalf("Import with Merge = %+v, %v; want carol stored and 3 records skipped", rep.Stored, err)
	}
}

func TestImportRefusesAnotherRelyingParty(t *testing.T) {
	t.Parallel()
	plain := simpleExport(t)
	refused(t, plain, authexport.ImportOptions{RPID: "other.test"}, authexport.ErrRPID)
	st := memstore.New()
	rep, err := importPlain(t, st, plain, authexport.ImportOptions{RPID: "other.test", DropPasskeys: true})
	if err != nil || rep.DroppedPasskeys != 2 {
		t.Fatalf("Import with DropPasskeys = %+v, %v; want 2 passkeys dropped", rep, err)
	}
	if _, err := st.CredentialByID(t.Context(), []byte("cred-alice")); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("a dropped passkey was stored: %v", err)
	}
	if _, err := st.UserHandle(t.Context(), "usr_alice", nil); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("a dropped user handle was stored: %v", err)
	}
}

func TestImportRefusesAnUnknownVersion(t *testing.T) {
	t.Parallel()
	plain := simpleExport(t)
	for _, v := range []any{2, 0, "1"} {
		bad := edit(t, plain, func(ls []map[string]any) []map[string]any { ls[0]["version"] = v; return ls })
		refused(t, bad, authexport.ImportOptions{}, authexport.ErrFormat)
	}
	bad := edit(t, plain, func(ls []map[string]any) []map[string]any { ls[0]["format"] = "other"; return ls })
	refused(t, bad, authexport.ImportOptions{}, authexport.ErrFormat)
}

func TestImportRefusesAnIncompleteFile(t *testing.T) {
	t.Parallel()
	plain := simpleExport(t)
	noEnd := edit(t, plain, func(ls []map[string]any) []map[string]any { return ls[:len(ls)-1] })
	refused(t, noEnd, authexport.ImportOptions{}, authexport.ErrFormat)
	noHeader := edit(t, plain, func(ls []map[string]any) []map[string]any { return ls[1:] })
	refused(t, noHeader, authexport.ImportOptions{}, authexport.ErrFormat)
	after := edit(t, plain, func(ls []map[string]any) []map[string]any { return append(ls, ls[1]) })
	refused(t, after, authexport.ImportOptions{}, authexport.ErrFormat)
	// A truncated ciphertext doesn't decrypt whole.
	id, r := recipient(t)
	cipher := encrypt(t, plain, r)
	_, err := authexport.Import(t.Context(), memstore.New(), bytes.NewReader(cipher[:len(cipher)-20]),
		authexport.ImportOptions{Identities: []age.Identity{id}, TOTPKeys: keyring(t, "b"), RPID: rp.ID})
	if err == nil {
		t.Fatal("a truncated file imported")
	}
}

func TestImportRefusesCountsThatDiffer(t *testing.T) {
	t.Parallel()
	plain := simpleExport(t)
	for _, field := range []string{"users", "agents", "emails", "passwords", "passkeys", "totp", "recovery_codes", "identities"} {
		bad := edit(t, plain, func(ls []map[string]any) []map[string]any {
			end := ls[len(ls)-1]
			n, ok := end[field].(float64)
			if !ok {
				t.Fatalf("the end line has no %s", field)
			}
			end[field] = n + 1
			return ls
		})
		refused(t, bad, authexport.ImportOptions{}, authexport.ErrFormat)
	}
	// A user line removed leaves the counts wrong.
	bad := edit(t, plain, func(ls []map[string]any) []map[string]any { return append(ls[:1], ls[2:]...) })
	refused(t, bad, authexport.ImportOptions{}, authexport.ErrFormat)
}

func TestImportRefusesAnUnknownLineType(t *testing.T) {
	t.Parallel()
	plain := simpleExport(t)
	bad := edit(t, plain, func(ls []map[string]any) []map[string]any {
		extra := map[string]any{"type": "webauthn_backup", "user": "usr_alice", "secret": "x"}
		return append(ls[:2], append([]map[string]any{extra}, ls[2:]...)...)
	})
	refused(t, bad, authexport.ImportOptions{}, authexport.ErrFormat)
	// Unknown fields are ignored.
	extra := edit(t, plain, func(ls []map[string]any) []map[string]any {
		for _, l := range ls {
			l["added_later"] = true
		}
		return ls
	})
	if _, err := importPlain(t, memstore.New(), extra, authexport.ImportOptions{}); err != nil {
		t.Fatalf("Import with unknown fields: %v", err)
	}
}

func TestImportRefusesBadPasswordHashes(t *testing.T) {
	t.Parallel()
	plain := simpleExport(t)
	withHash := func(h string) []byte {
		return edit(t, plain, func(ls []map[string]any) []map[string]any {
			pw, ok := ls[1]["password"].(map[string]any)
			if !ok {
				t.Fatal("alice has no password")
			}
			pw["hash"] = h
			return ls
		})
	}
	good, err := bcrypt.GenerateFromPassword([]byte("x"), 10)
	if err != nil {
		t.Fatal(err)
	}
	for name, h := range map[string]string{
		"unparseable":     "$argon2id$v=19$m=19456",
		"beyond limits":   "$argon2id$v=19$m=4194304,t=1,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2g",
		"bcrypt cost 15":  string(good[:4]) + "15" + string(good[6:]),
		"another hasher":  "pbkdf2_sha256$600000$salt$hash",
		"empty, not null": "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			refused(t, withHash(h), authexport.ImportOptions{AcceptBcrypt: true}, authexport.ErrPasswordHash)
		})
	}
	refused(t, withHash(string(good)), authexport.ImportOptions{}, authexport.ErrPasswordHash)
	if _, err := importPlain(t, memstore.New(), withHash(string(good)), authexport.ImportOptions{AcceptBcrypt: true}); err != nil {
		t.Fatalf("Import of bcrypt with AcceptBcrypt: %v", err)
	}
}

func TestImportRefusesSharedAddresses(t *testing.T) {
	t.Parallel()
	plain := simpleExport(t)
	for _, address := range []string{"alice@example.com", "ALICE@example.com"} {
		bad := edit(t, plain, func(ls []map[string]any) []map[string]any {
			key := strings.ToLower(address)
			ls[2]["email"] = map[string]any{"key": key, "address": address, "created_at": "2026-12-01T09:00:00Z"}
			return ls
		})
		refused(t, bad, authexport.ImportOptions{}, authexport.ErrSharedAddress)
		refused(t, bad, authexport.ImportOptions{Merge: true}, authexport.ErrSharedAddress)
	}
	// A key that isn't the normalized address can't hide a duplicate.
	bad := edit(t, plain, func(ls []map[string]any) []map[string]any {
		ls[2]["email"] = map[string]any{"key": "other@example.com", "address": "alice@example.com", "created_at": "2026-12-01T09:00:00Z"}
		return ls
	})
	refused(t, bad, authexport.ImportOptions{}, authexport.ErrFormat)
}

func TestImportRefusesLongLines(t *testing.T) {
	t.Parallel()
	plain := simpleExport(t)
	bad := edit(t, plain, func(ls []map[string]any) []map[string]any {
		ls[1]["padding"] = strings.Repeat("x", authexport.MaxLine)
		return ls
	})
	refused(t, bad, authexport.ImportOptions{}, authexport.ErrFormat)
}

func TestImportRefusesTamperedCredentials(t *testing.T) {
	t.Parallel()
	plain := simpleExport(t)
	bad := edit(t, plain, func(ls []map[string]any) []map[string]any {
		pk, ok := ls[1]["passkeys"].(map[string]any)
		creds, ok2 := pk["credentials"].([]any)
		if !ok || !ok2 || len(creds) == 0 {
			t.Fatal("alice has no passkey")
		}
		cred, ok := creds[0].(map[string]any)
		if !ok {
			t.Fatal("alice's passkey isn't an object")
		}
		cred["public_key"] = "AAAA"
		return ls
	})
	refused(t, bad, authexport.ImportOptions{}, authexport.ErrFormat)
}

func TestImportDryRunStoresNothing(t *testing.T) {
	t.Parallel()
	plain := simpleExport(t)
	st := memstore.New()
	rep, err := importPlain(t, st, plain, authexport.ImportOptions{DryRun: true})
	if err != nil || rep.File.Users != 2 || rep.File.Agents != 1 || rep.Stored.Users != 0 {
		t.Fatalf("a dry run = %+v, %v; want the file's counts and nothing stored", rep, err)
	}
	if users := usersOf(t, st); len(users) != 0 {
		t.Fatalf("a dry run stored %v", users)
	}
	// A dry run runs every check.
	bad := edit(t, plain, func(ls []map[string]any) []map[string]any { return ls[:len(ls)-1] })
	if _, err := importPlain(t, st, bad, authexport.ImportOptions{DryRun: true}); !errors.Is(err, authexport.ErrFormat) {
		t.Fatalf("a dry run of an incomplete file: err = %v", err)
	}
}

func TestImportNeedsTheRightIdentity(t *testing.T) {
	t.Parallel()
	plain := simpleExport(t)
	_, r := recipient(t)
	other, _ := recipient(t)
	_, err := authexport.Import(t.Context(), memstore.New(), bytes.NewReader(encrypt(t, plain, r)),
		authexport.ImportOptions{Identities: []age.Identity{other}, TOTPKeys: keyring(t, "b"), RPID: rp.ID})
	if err == nil {
		t.Fatal("an import with another identity succeeded")
	}
	// A plaintext file isn't accepted either.
	if _, err := authexport.Import(t.Context(), memstore.New(), bytes.NewReader(plain),
		authexport.ImportOptions{Identities: []age.Identity{other}, TOTPKeys: keyring(t, "b"), RPID: rp.ID}); err == nil {
		t.Fatal("a plaintext file imported")
	}
}

// withAgent replaces the agent line of plain.
func withAgent(t *testing.T, plain []byte, change func(map[string]any)) []byte {
	t.Helper()
	return edit(t, plain, func(ls []map[string]any) []map[string]any {
		for _, l := range ls {
			if l["type"] == "agent" {
				change(l)
			}
		}
		return ls
	})
}

func TestImportRefusesAnAgentWithAnUnknownOwner(t *testing.T) {
	t.Parallel()
	plain := simpleExport(t)
	// An owner that isn't a user of the file, such as an existing user of
	// the target, is refused, with or without Merge.
	for _, owner := range []string{"usr_nobody", "usr_admin", ""} {
		bad := withAgent(t, plain, func(a map[string]any) { a["owner"] = owner })
		refused(t, bad, authexport.ImportOptions{}, authexport.ErrAgentOwner)
		refused(t, bad, authexport.ImportOptions{Merge: true}, authexport.ErrAgentOwner)
	}
}

func TestMergeSkipsAgentsOfExistingUsers(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	plain := simpleExport(t)
	st := memstore.New()
	// The target holds alice, without agents.
	alice := edit(t, plain, func(ls []map[string]any) []map[string]any {
		return []map[string]any{ls[0], ls[1], {"type": "end", "users": 1, "agents": 0, "emails": 1, "passwords": 1, "passkeys": 1, "totp": 1, "recovery_codes": 1, "identities": 1}}
	})
	if _, err := importPlain(t, st, alice, authexport.ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	// A file that holds alice too, and an agent for her with wide scopes.
	bad := withAgent(t, plain, func(a map[string]any) { a["scopes"] = []any{"admin", "repo"} })
	rep, err := importPlain(t, st, bad, authexport.ImportOptions{Merge: true})
	if err != nil {
		t.Fatalf("Import with Merge: %v", err)
	}
	var skipped bool
	for _, c := range rep.Stored.Skipped {
		skipped = skipped || (c.Agent == "agt_1" && c.Record == auth.ConflictOwner)
	}
	if rep.Stored.Agents != 0 || !skipped {
		t.Fatalf("Import with Merge = %+v; want agt_1 skipped for its owner", rep.Stored)
	}
	if _, err := st.Agent(ctx, "agt_1"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("an imported agent was attached to a user who existed: %v", err)
	}
}

func TestImportRefusesInvalidAgents(t *testing.T) {
	t.Parallel()
	plain := simpleExport(t)
	for name, change := range map[string]func(map[string]any){
		"a scope with a space":  func(a map[string]any) { a["scopes"] = []any{"repo write"} },
		"an empty scope":        func(a map[string]any) { a["scopes"] = []any{""} },
		"unsorted scopes":       func(a map[string]any) { a["scopes"] = []any{"repo", "admin"} },
		"duplicate scopes":      func(a map[string]any) { a["scopes"] = []any{"repo", "repo"} },
		"a name over 100 bytes": func(a map[string]any) { a["name"] = strings.Repeat("x", 101) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			refused(t, withAgent(t, plain, change), authexport.ImportOptions{}, authexport.ErrFormat)
		})
	}
}
