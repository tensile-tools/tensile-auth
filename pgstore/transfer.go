package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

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

// importLock serializes imports.
const importLock int64 = 0x7465_6e73_696d_706f // "tensimpo"

var errBadHash = errors.New("pgstore: a stored hash isn't 32 bytes")

// readTx runs fn in one REPEATABLE READ, READ ONLY transaction, so every
// read in it sees one snapshot.
func (s *Store) readTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("pgstore: beginning export: %w", err)
	}
	if _, err = tx.Exec(ctx, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"); err != nil {
		err = fmt.Errorf("pgstore: beginning export: %w", err)
	} else {
		err = fn(tx)
	}
	return errors.Join(err, tx.Rollback(context.WithoutCancel(ctx)))
}

// ExportUsers implements [auth.TransferStore]. Text compares with the C
// collation, so the order is byte order whatever the database's
// collation.
func (s *Store) ExportUsers(ctx context.Context, fn func(auth.UserExport) error) error {
	return s.readTx(ctx, func(tx pgx.Tx) error {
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

func userBatch(ctx context.Context, tx pgx.Tx, after string) ([]auth.UserID, error) {
	rows, err := tx.Query(ctx, `SELECT user_id FROM (`+signInUsers+`) AS u
		WHERE user_id COLLATE "C" > $1::text ORDER BY user_id COLLATE "C" LIMIT $2`, after, exportBatch)
	if err != nil {
		return nil, fmt.Errorf("pgstore: listing users: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("pgstore: listing users: %w", err)
	}
	out := make([]auth.UserID, len(ids))
	for i, id := range ids {
		out[i] = auth.UserID(id)
	}
	return out, nil
}

// batch collects the records of one batch of users.
type batch map[auth.UserID]*auth.UserExport

// exportQueries read each table for a batch. order is the order within
// one user, after user_id, which every store follows.
var exportQueries = []struct {
	query, order string
	scan         func(batch, pgx.Rows) error
}{
	{"SELECT " + emailColumns + " FROM auth_emails", "", batch.email},
	{"SELECT user_id, hash, version, changed_at FROM auth_passwords", "", batch.password},
	{"SELECT user_id, handle FROM auth_user_handles", "", batch.handle},
	{"SELECT " + credentialColumns + " FROM auth_credentials", ", id", batch.credential},
	{"SELECT user_id, sealed, last_step, failures, created_at, confirmed_at, disabled_at FROM auth_totp", "", batch.totp},
	{"SELECT user_id, hash FROM auth_recovery_codes", ", hash", batch.recoveryCode},
	{"SELECT " + identityColumns + " FROM auth_identities", `, issuer COLLATE "C", subject COLLATE "C"`, batch.identity},
}

// readUsers reads the records of users with IDs in (after, ids[last]], in
// the order of ids.
func readUsers(ctx context.Context, tx pgx.Tx, after string, ids []auth.UserID) ([]*auth.UserExport, error) {
	out := make([]*auth.UserExport, len(ids))
	b := make(batch, len(ids))
	for i, id := range ids {
		out[i] = &auth.UserExport{User: id}
		b[id] = out[i]
	}
	last := string(ids[len(ids)-1])
	for _, q := range exportQueries {
		query := q.query + ` WHERE user_id COLLATE "C" > $1::text AND user_id COLLATE "C" <= $2::text
			ORDER BY user_id COLLATE "C"` + q.order
		if err := b.read(ctx, tx, query, q.scan, after, last); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (b batch) read(ctx context.Context, tx pgx.Tx, query string, scan func(batch, pgx.Rows) error, args ...any) error {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("pgstore: exporting: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(b, rows); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("pgstore: exporting: %w", err)
	}
	return nil
}

func (b batch) email(r pgx.Rows) error {
	e, err := scanEmail(r)
	if u := b[e.User]; err == nil && u != nil {
		u.Email = &e
	}
	return err
}

func (b batch) password(r pgx.Rows) error {
	var (
		p    auth.PasswordRecord
		user string
	)
	if err := r.Scan(&user, &p.Hash, &p.Version, &p.ChangedAt); err != nil {
		return fmt.Errorf("pgstore: reading password: %w", err)
	}
	p.User, p.ChangedAt = auth.UserID(user), p.ChangedAt.UTC()
	if u := b[p.User]; u != nil {
		u.Password = &p
	}
	return nil
}

func (b batch) handle(r pgx.Rows) error {
	var (
		user   string
		handle []byte
	)
	if err := r.Scan(&user, &handle); err != nil {
		return fmt.Errorf("pgstore: reading user handle: %w", err)
	}
	if u := b[auth.UserID(user)]; u != nil {
		u.Handle = handle
	}
	return nil
}

func (b batch) credential(r pgx.Rows) error {
	c, err := scanCredential(r)
	if u := b[c.User]; err == nil && u != nil {
		u.Credentials = append(u.Credentials, c)
	}
	return err
}

func (b batch) totp(r pgx.Rows) error {
	var (
		f                   auth.TOTPRecord
		user                string
		confirmed, disabled *time.Time
	)
	if err := r.Scan(&user, &f.Sealed, &f.LastStep, &f.Failures, &f.CreatedAt, &confirmed, &disabled); err != nil {
		return fmt.Errorf("pgstore: reading TOTP factor: %w", err)
	}
	f.User, f.CreatedAt = auth.UserID(user), f.CreatedAt.UTC()
	f.ConfirmedAt, f.DisabledAt = deref(confirmed).UTC(), deref(disabled).UTC()
	if u := b[f.User]; u != nil {
		u.TOTP = &f
	}
	return nil
}

func (b batch) recoveryCode(r pgx.Rows) error {
	var (
		user string
		hash []byte
	)
	if err := r.Scan(&user, &hash); err != nil {
		return fmt.Errorf("pgstore: reading recovery code: %w", err)
	}
	if len(hash) != 32 {
		return errBadHash
	}
	if u := b[auth.UserID(user)]; u != nil {
		u.RecoveryCodes = append(u.RecoveryCodes, [32]byte(hash))
	}
	return nil
}

func (b batch) identity(r pgx.Rows) error {
	rec, err := scanIdentity(r)
	if u := b[rec.User]; err == nil && u != nil {
		u.Identities = append(u.Identities, rec)
	}
	return err
}

// ExportAgents implements [auth.TransferStore].
func (s *Store) ExportAgents(ctx context.Context, fn func(auth.Agent) error) error {
	return s.readTx(ctx, func(tx pgx.Tx) error {
		after := ""
		for {
			rows, err := tx.Query(ctx, "SELECT "+agentColumns+` FROM auth_agents
				WHERE owner_id <> '' AND id COLLATE "C" > $1::text ORDER BY id COLLATE "C" LIMIT $2`, after, exportBatch)
			if err != nil {
				return fmt.Errorf("pgstore: listing agents: %w", err)
			}
			agents, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (auth.Agent, error) { return scanAgent(r) })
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

// ImportUsers implements [auth.TransferStore]. Imports take an advisory
// lock, so two never interleave. A concurrent sign-up that takes a key
// first makes the import fail on a unique constraint, with
// [auth.ErrImportConflict], and store nothing.
func (s *Store) ImportUsers(ctx context.Context, in auth.Import, ev auth.Event) (auth.ImportResult, error) {
	var res auth.ImportResult
	err := inTx(ctx, s.db, func(tx pgx.Tx) error {
		res = auth.ImportResult{}
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", importLock); err != nil {
			return fmt.Errorf("pgstore: locking imports: %w", err)
		}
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
		if err := insertEvent(ctx, tx, &ev); err != nil {
			return err
		}
		return notifyChange(ctx, tx)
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

func checkEmpty(ctx context.Context, tx pgx.Tx) error {
	var taken bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS ("+signInUsers+")").Scan(&taken); err != nil {
		return fmt.Errorf("pgstore: checking the store is empty: %w", err)
	}
	if taken {
		return auth.ErrTargetNotEmpty
	}
	return nil
}

func importErr(what string, err error) error {
	if isUniqueViolation(err) {
		return fmt.Errorf("%w: %s was stored concurrently", auth.ErrImportConflict, what)
	}
	return fmt.Errorf("pgstore: importing %s: %w", what, err)
}

// importUsers stores each user without a conflict, and returns the
// users it stored.
func importUsers(ctx context.Context, tx pgx.Tx, users []auth.UserExport, res *auth.ImportResult) (map[auth.UserID]bool, error) {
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
			if _, err := tx.Exec(ctx, st.query, st.args...); err != nil {
				return nil, importErr(st.what, err)
			}
		}
		stored[u.User] = true
		res.Users++
	}
	return stored, nil
}

// importAgents stores each agent whose owner this import stored and
// whose ID is free. It never attaches an agent to another user.
func importAgents(ctx context.Context, tx pgx.Tx, agents []auth.Agent, owners map[auth.UserID]bool, res *auth.ImportResult) error {
	for i := range agents {
		a := &agents[i]
		if !owners[a.Owner] {
			res.Skipped = append(res.Skipped, auth.ImportConflict{Agent: a.ID, Record: auth.ConflictOwner})
			continue
		}
		err := exists(ctx, tx, auth.ErrNotFound, "SELECT 1 FROM auth_agents WHERE id = $1", string(a.ID))
		switch {
		case err == nil:
			res.Skipped = append(res.Skipped, auth.ImportConflict{Agent: a.ID, Record: auth.ConflictAgent})
			continue
		case !errors.Is(err, auth.ErrNotFound):
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO auth_agents (`+agentColumns+`)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`, string(a.ID), string(a.Owner), a.Name, scopes(a.Scopes),
			a.CreatedAt, nullTime(a.DisabledAt), a.ClaimedType, a.TypeVerified, nullTime(a.ClaimBy),
			nullTime(a.ClaimedAt)); err != nil {
			return importErr("an agent", err)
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
func userConflict(ctx context.Context, tx pgx.Tx, u *auth.UserExport) (string, error) {
	checks := []statement{{auth.ConflictUser, "SELECT 1 FROM (" + signInUsers + ") AS u WHERE user_id = $1", []any{string(u.User)}}}
	if u.Email != nil {
		checks = append(checks, statement{auth.ConflictEmail, "SELECT 1 FROM auth_emails WHERE email = $1", []any{u.Email.Key}})
	}
	if u.Handle != nil {
		checks = append(checks, statement{auth.ConflictHandle, "SELECT 1 FROM auth_user_handles WHERE handle = $1", []any{u.Handle}})
	}
	for i := range u.Credentials {
		checks = append(checks, statement{auth.ConflictCredential, "SELECT 1 FROM auth_credentials WHERE id = $1", []any{u.Credentials[i].ID}})
	}
	for _, h := range u.RecoveryCodes {
		checks = append(checks, statement{auth.ConflictRecoveryCode, "SELECT 1 FROM auth_recovery_codes WHERE hash = $1", []any{h[:]}})
	}
	for _, r := range u.Identities {
		checks = append(checks, statement{
			auth.ConflictIdentity,
			"SELECT 1 FROM auth_identities WHERE issuer = $1 AND subject = $2",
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
	user := string(u.User)
	if e := u.Email; e != nil {
		out = append(out, statement{
			"an address", "INSERT INTO auth_emails (" + emailColumns + ") VALUES ($1, $2, $3, $4, $5)",
			[]any{e.Key, e.Address, user, e.CreatedAt, nullTime(e.VerifiedAt)},
		})
	}
	if p := u.Password; p != nil {
		out = append(out, statement{
			"a password", "INSERT INTO auth_passwords (user_id, hash, version, changed_at) VALUES ($1, $2, $3, $4)",
			[]any{user, p.Hash, p.Version, p.ChangedAt},
		})
	}
	if u.Handle != nil {
		out = append(out, statement{"a user handle", "INSERT INTO auth_user_handles (user_id, handle) VALUES ($1, $2)", []any{user, u.Handle}})
	}
	for i := range u.Credentials {
		c := &u.Credentials[i]
		out = append(out, statement{
			"a credential", "INSERT INTO auth_credentials (" + credentialColumns + `)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			[]any{
				c.ID, user, c.Name, int64(c.SignCount), c.BackupEligible, c.BackupState, c.PRF, c.CreatedAt,
				c.LastUsedAt, nullTime(c.CloneWarnedAt), c.Data,
			},
		})
	}
	if f := u.TOTP; f != nil {
		out = append(out, statement{
			"a TOTP factor", `INSERT INTO auth_totp
			(user_id, sealed, last_step, failures, created_at, confirmed_at, disabled_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			[]any{user, f.Sealed, f.LastStep, f.Failures, f.CreatedAt, nullTime(f.ConfirmedAt), nullTime(f.DisabledAt)},
		})
	}
	for _, h := range u.RecoveryCodes {
		out = append(out, statement{"a recovery code", "INSERT INTO auth_recovery_codes (hash, user_id) VALUES ($1, $2)", []any{h[:], user}})
	}
	for _, r := range u.Identities {
		out = append(out, statement{
			"an identity", "INSERT INTO auth_identities (" + identityColumns + ") VALUES ($1, $2, $3, $4, $5)",
			[]any{r.Issuer, r.Subject, user, r.CreatedAt, r.LastUsedAt},
		})
	}
	return out
}
