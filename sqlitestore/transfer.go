package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	auth "tensile.tools/auth"
)

var _ auth.TransferStore = (*Store)(nil)

// exportBatch is how many users or agents an export reads at a time.
const exportBatch = 500

// signInUsers selects the ID of every user with a sign-in record.
const signInUsers = `SELECT user_id FROM auth_emails UNION SELECT user_id FROM auth_passwords
	UNION SELECT user_id FROM auth_user_handles UNION SELECT user_id FROM auth_credentials
	UNION SELECT user_id FROM auth_totp UNION SELECT user_id FROM auth_recovery_codes
	UNION SELECT user_id FROM auth_identities`

var errBadHash = errors.New("sqlitestore: a stored hash isn't 32 bytes")

// readTx runs fn in one read-only transaction: a deferred transaction
// with query_only on, which reads one WAL snapshot while other
// connections write.
func (s *Store) readTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("sqlitestore: beginning export: %w", err)
	}
	err = fn(tx)
	return errors.Join(err, ignoreDone(tx.Rollback()))
}

// ExportUsers implements [auth.TransferStore]. TEXT and BLOB compare byte
// by byte, so ORDER BY gives byte order.
func (s *Store) ExportUsers(ctx context.Context, fn func(auth.UserExport) error) error {
	return s.readTx(ctx, func(tx *sql.Tx) error {
		after := ""
		for {
			ids, err := userBatch(ctx, tx, after)
			if err != nil || len(ids) == 0 {
				return err
			}
			users, err := readUsers(ctx, tx, after, ids)
			if err != nil {
				return err
			}
			for _, u := range users {
				if err := fn(*u); err != nil {
					return err
				}
			}
			after = string(ids[len(ids)-1])
		}
	})
}

// userBatch returns the next IDs of users with a sign-in record after
// after.
func userBatch(ctx context.Context, tx *sql.Tx, after string) ([]auth.UserID, error) {
	rows, err := tx.QueryContext(ctx, "SELECT user_id FROM ("+signInUsers+") WHERE user_id > ? ORDER BY user_id LIMIT ?",
		after, exportBatch)
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: listing users: %w", err)
	}
	defer rows.Close()
	var ids []auth.UserID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("sqlitestore: listing users: %w", err)
		}
		ids = append(ids, auth.UserID(id))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlitestore: listing users: %w", err)
	}
	return ids, nil
}

// batch collects the records of one batch of users.
type batch map[auth.UserID]*auth.UserExport

// exportQueries read each table for a batch. order is the order within
// one user, after user_id, which every store follows.
var exportQueries = []struct {
	query, order string
	scan         func(batch, *sql.Rows) error
}{
	{"SELECT " + emailColumns + " FROM auth_emails", "", batch.email},
	{"SELECT user_id, hash, version, changed_at FROM auth_passwords", "", batch.password},
	{"SELECT user_id, handle FROM auth_user_handles", "", batch.handle},
	{"SELECT " + credentialColumns + " FROM auth_credentials", ", id", batch.credential},
	{"SELECT user_id, sealed, last_step, failures, created_at, confirmed_at, disabled_at FROM auth_totp", "", batch.totp},
	{"SELECT user_id, hash FROM auth_recovery_codes", ", hash", batch.recoveryCode},
	{"SELECT " + identityColumns + " FROM auth_identities", ", issuer, subject", batch.identity},
}

// readUsers reads the records of users with IDs in (after, ids[last]], in
// the order of ids.
func readUsers(ctx context.Context, tx *sql.Tx, after string, ids []auth.UserID) ([]*auth.UserExport, error) {
	out := make([]*auth.UserExport, len(ids))
	b := make(batch, len(ids))
	for i, id := range ids {
		out[i] = &auth.UserExport{User: id}
		b[id] = out[i]
	}
	last := string(ids[len(ids)-1])
	for _, q := range exportQueries {
		query := q.query + " WHERE user_id > ? AND user_id <= ? ORDER BY user_id" + q.order
		if err := b.read(ctx, tx, query, q.scan, after, last); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (b batch) read(ctx context.Context, tx *sql.Tx, query string, scan func(batch, *sql.Rows) error, args ...any) error {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("sqlitestore: exporting: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(b, rows); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("sqlitestore: exporting: %w", err)
	}
	return nil
}

func (b batch) email(r *sql.Rows) error {
	e, err := scanEmail(r)
	if u := b[e.User]; err == nil && u != nil {
		u.Email = &e
	}
	return err
}

func (b batch) password(r *sql.Rows) error {
	var (
		p       auth.PasswordRecord
		changed int64
	)
	if err := r.Scan(&p.User, &p.Hash, &p.Version, &changed); err != nil {
		return fmt.Errorf("sqlitestore: reading password: %w", err)
	}
	p.ChangedAt = fromMicros(changed)
	if u := b[p.User]; u != nil {
		u.Password = &p
	}
	return nil
}

func (b batch) handle(r *sql.Rows) error {
	var (
		id     auth.UserID
		handle []byte
	)
	if err := r.Scan(&id, &handle); err != nil {
		return fmt.Errorf("sqlitestore: reading user handle: %w", err)
	}
	if u := b[id]; u != nil {
		u.Handle = handle
	}
	return nil
}

func (b batch) credential(r *sql.Rows) error {
	c, err := scanCredential(r)
	if u := b[c.User]; err == nil && u != nil {
		u.Credentials = append(u.Credentials, c)
	}
	return err
}

func (b batch) totp(r *sql.Rows) error {
	var (
		f                   auth.TOTPRecord
		created             int64
		confirmed, disabled sql.NullInt64
	)
	if err := r.Scan(&f.User, &f.Sealed, &f.LastStep, &f.Failures, &created, &confirmed, &disabled); err != nil {
		return fmt.Errorf("sqlitestore: reading TOTP factor: %w", err)
	}
	f.CreatedAt, f.ConfirmedAt, f.DisabledAt = fromMicros(created), fromNullMicros(confirmed), fromNullMicros(disabled)
	if u := b[f.User]; u != nil {
		u.TOTP = &f
	}
	return nil
}

func (b batch) recoveryCode(r *sql.Rows) error {
	var (
		id   auth.UserID
		hash []byte
	)
	if err := r.Scan(&id, &hash); err != nil {
		return fmt.Errorf("sqlitestore: reading recovery code: %w", err)
	}
	if len(hash) != 32 {
		return errBadHash
	}
	if u := b[id]; u != nil {
		u.RecoveryCodes = append(u.RecoveryCodes, [32]byte(hash))
	}
	return nil
}

func (b batch) identity(r *sql.Rows) error {
	rec, err := scanIdentity(r)
	if u := b[rec.User]; err == nil && u != nil {
		u.Identities = append(u.Identities, rec)
	}
	return err
}

// ExportAgents implements [auth.TransferStore].
func (s *Store) ExportAgents(ctx context.Context, fn func(auth.Agent) error) error {
	return s.readTx(ctx, func(tx *sql.Tx) error {
		after := ""
		for {
			agents, err := agentBatch(ctx, tx, after)
			if err != nil || len(agents) == 0 {
				return err
			}
			for i := range agents {
				if err := fn(agents[i]); err != nil {
					return err
				}
			}
			after = string(agents[len(agents)-1].ID)
		}
	})
}

func agentBatch(ctx context.Context, tx *sql.Tx, after string) ([]auth.Agent, error) {
	rows, err := tx.QueryContext(ctx, "SELECT "+agentColumns+` FROM auth_agents
		WHERE owner_id != '' AND id > ? ORDER BY id LIMIT ?`, after, exportBatch)
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: listing agents: %w", err)
	}
	defer rows.Close()
	var out []auth.Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlitestore: listing agents: %w", err)
	}
	return out, nil
}

// ImportUsers implements [auth.TransferStore]. It runs in one immediate
// transaction, so no other writer runs between its checks and its
// inserts.
func (s *Store) ImportUsers(ctx context.Context, in auth.Import, ev auth.Event) (auth.ImportResult, error) {
	var res auth.ImportResult
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		res = auth.ImportResult{}
		if !in.Merge {
			if err := checkEmpty(ctx, tx); err != nil {
				return err
			}
		}
		stored, err := importUsers(ctx, tx, in.Users, &res)
		if err != nil {
			return err
		}
		if err := importAgents(ctx, tx, in.Agents, stored, &res); err != nil {
			return err
		}
		if len(res.Skipped) > 0 && !in.Merge {
			return auth.ErrImportConflict
		}
		ev.Count = res.Users
		return insertEvent(ctx, tx, &ev)
	})
	return importResult(res, err)
}

// importResult clears the counts of a failed import, and keeps the
// conflicts only when they refused it.
func importResult(res auth.ImportResult, err error) (auth.ImportResult, error) {
	if err == nil {
		return res, nil
	}
	if !errors.Is(err, auth.ErrImportConflict) {
		res.Skipped = nil
	}
	res.Users, res.Agents = 0, 0
	return res, err
}

func checkEmpty(ctx context.Context, tx *sql.Tx) error {
	var taken bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS ("+signInUsers+")").Scan(&taken); err != nil {
		return fmt.Errorf("sqlitestore: checking the store is empty: %w", err)
	}
	if taken {
		return auth.ErrTargetNotEmpty
	}
	return nil
}

// importUsers stores each user without a conflict, and returns the
// users it stored.
func importUsers(ctx context.Context, tx *sql.Tx, users []auth.UserExport, res *auth.ImportResult) (map[auth.UserID]bool, error) {
	stored := map[auth.UserID]bool{}
	for i := range users {
		u := &users[i]
		record, err := userConflict(ctx, tx, u)
		if err != nil {
			return nil, err
		}
		if record != "" {
			res.Skipped = append(res.Skipped, auth.ImportConflict{User: u.User, Record: record})
			continue
		}
		for _, st := range userRows(u) {
			if _, err := tx.ExecContext(ctx, st.query, st.args...); err != nil {
				return nil, fmt.Errorf("sqlitestore: importing %s: %w", st.what, err)
			}
		}
		stored[u.User] = true
		res.Users++
	}
	return stored, nil
}

// importAgents stores each agent whose owner this import stored and
// whose ID is free. It never attaches an agent to another user.
func importAgents(ctx context.Context, tx *sql.Tx, agents []auth.Agent, owners map[auth.UserID]bool, res *auth.ImportResult) error {
	for i := range agents {
		a := &agents[i]
		if !owners[a.Owner] {
			res.Skipped = append(res.Skipped, auth.ImportConflict{Agent: a.ID, Record: auth.ConflictOwner})
			continue
		}
		err := exists(ctx, tx, auth.ErrNotFound, "SELECT 1 FROM auth_agents WHERE id = ?", a.ID)
		switch {
		case err == nil:
			res.Skipped = append(res.Skipped, auth.ImportConflict{Agent: a.ID, Record: auth.ConflictAgent})
			continue
		case !errors.Is(err, auth.ErrNotFound):
			return err
		}
		scopes, err := encodeScopes(a.Scopes)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_agents (`+agentColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.ID, a.Owner, a.Name, scopes, micros(a.CreatedAt), nullMicros(a.DisabledAt), a.ClaimedType, a.TypeVerified,
			nullMicros(a.ClaimBy), nullMicros(a.ClaimedAt)); err != nil {
			return fmt.Errorf("sqlitestore: importing an agent: %w", err)
		}
		res.Agents++
	}
	return nil
}

// statement is one SQL statement with its arguments, and what it checks
// or stores.
type statement struct {
	what, query string
	args        []any
}

// userConflict returns what u's first conflicting record collides with,
// or empty. It sees the rows this import stored so far.
func userConflict(ctx context.Context, tx *sql.Tx, u *auth.UserExport) (string, error) {
	checks := []statement{{auth.ConflictUser, "SELECT 1 FROM (" + signInUsers + ") WHERE user_id = ?", []any{u.User}}}
	if u.Email != nil {
		checks = append(checks, statement{auth.ConflictEmail, "SELECT 1 FROM auth_emails WHERE email = ?", []any{u.Email.Key}})
	}
	if u.Handle != nil {
		checks = append(checks, statement{auth.ConflictHandle, "SELECT 1 FROM auth_user_handles WHERE handle = ?", []any{u.Handle}})
	}
	for i := range u.Credentials {
		checks = append(checks, statement{auth.ConflictCredential, "SELECT 1 FROM auth_credentials WHERE id = ?", []any{u.Credentials[i].ID}})
	}
	for _, h := range u.RecoveryCodes {
		checks = append(checks, statement{auth.ConflictRecoveryCode, "SELECT 1 FROM auth_recovery_codes WHERE hash = ?", []any{h[:]}})
	}
	for _, r := range u.Identities {
		checks = append(checks, statement{
			auth.ConflictIdentity,
			"SELECT 1 FROM auth_identities WHERE issuer = ? AND subject = ?",
			[]any{r.Issuer, r.Subject},
		})
	}
	for _, c := range checks {
		err := exists(ctx, tx, auth.ErrNotFound, c.query, c.args...)
		switch {
		case err == nil:
			return c.what, nil
		case !errors.Is(err, auth.ErrNotFound):
			return "", err
		}
	}
	return "", nil
}

// userRows returns the inserts that store every record of u.
func userRows(u *auth.UserExport) []statement {
	var out []statement
	if e := u.Email; e != nil {
		out = append(out, statement{
			"an address", "INSERT INTO auth_emails (" + emailColumns + ") VALUES (?, ?, ?, ?, ?)",
			[]any{e.Key, e.Address, u.User, micros(e.CreatedAt), nullMicros(e.VerifiedAt)},
		})
	}
	if p := u.Password; p != nil {
		out = append(out, statement{
			"a password", "INSERT INTO auth_passwords (user_id, hash, version, changed_at) VALUES (?, ?, ?, ?)",
			[]any{u.User, p.Hash, p.Version, micros(p.ChangedAt)},
		})
	}
	if u.Handle != nil {
		out = append(out, statement{"a user handle", "INSERT INTO auth_user_handles (user_id, handle) VALUES (?, ?)", []any{u.User, u.Handle}})
	}
	for i := range u.Credentials {
		c := &u.Credentials[i]
		out = append(out, statement{
			"a credential", "INSERT INTO auth_credentials (" + credentialColumns + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			[]any{
				c.ID, u.User, c.Name, c.SignCount, c.BackupEligible, c.BackupState, c.PRF, micros(c.CreatedAt),
				micros(c.LastUsedAt), nullMicros(c.CloneWarnedAt), c.Data,
			},
		})
	}
	if f := u.TOTP; f != nil {
		out = append(out, statement{
			"a TOTP factor", `INSERT INTO auth_totp
			(user_id, sealed, last_step, failures, created_at, confirmed_at, disabled_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			[]any{u.User, f.Sealed, f.LastStep, f.Failures, micros(f.CreatedAt), nullMicros(f.ConfirmedAt), nullMicros(f.DisabledAt)},
		})
	}
	for _, h := range u.RecoveryCodes {
		out = append(out, statement{"a recovery code", "INSERT INTO auth_recovery_codes (hash, user_id) VALUES (?, ?)", []any{h[:], u.User}})
	}
	for _, r := range u.Identities {
		out = append(out, statement{
			"an identity", "INSERT INTO auth_identities (" + identityColumns + ") VALUES (?, ?, ?, ?, ?)",
			[]any{r.Issuer, r.Subject, u.User, micros(r.CreatedAt), micros(r.LastUsedAt)},
		})
	}
	return out
}
