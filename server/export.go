package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"filippo.io/age"

	auth "tensile.tools/auth"
	"tensile.tools/auth/authexport"
	"tensile.tools/auth/pgstore"
	"tensile.tools/auth/sqlitestore"
)

// exportSource is the Source of the events export and import record.
const exportSource = "cli"

// cmdFlags are a subcommand's own flags, taken out of the arguments
// before the rest go to the configuration's flags.
type cmdFlags struct {
	values map[string][]string
	bools  map[string]bool
}

// takeFlags removes the flags named in strs (which take a value) and
// bools from args, in --name value or --name=value form, and returns
// them with the remaining arguments.
func takeFlags(args, strs, bools []string) (cmdFlags, []string, error) {
	f := cmdFlags{values: map[string][]string{}, bools: map[string]bool{}}
	isStr := map[string]bool{}
	for _, s := range strs {
		isStr[s] = true
	}
	isBool := map[string]bool{}
	for _, s := range bools {
		isBool[s] = true
	}
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		switch {
		case !strings.HasPrefix(a, "-"):
			rest = append(rest, a)
		case isBool[name]:
			if hasVal {
				return f, nil, fmt.Errorf("--%s takes no value", name)
			}
			f.bools[name] = true
		case isStr[name]:
			if !hasVal {
				if i+1 >= len(args) {
					return f, nil, fmt.Errorf("--%s needs a value", name)
				}
				i++
				val = args[i]
			}
			f.values[name] = append(f.values[name], val)
		default:
			rest = append(rest, a)
		}
	}
	return f, rest, nil
}

func (f cmdFlags) one(name string) string {
	if v := f.values[name]; len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}

// transferStore opens the library's store on db for export and import.
func transferStore(ctx context.Context, db *database) (authexport.Store, string, error) {
	if db.kind == dbPostgres {
		return pgstore.New(db.pool), "postgres", nil
	}
	st, err := sqlitestore.New(ctx, db.sql)
	return st, "sqlite", err
}

// openForTransfer loads the configuration, opens the database, and
// checks its schema and the master key. The database must be migrated to
// exactly this binary's schema. prepare writes the key-check value and
// the first keys when the database has none, as serve's first start
// does, so an import into a fresh install can seal TOTP secrets.
func openForTransfer(ctx context.Context, e Env, args []string, prepare bool) (*Config, *database, *keySet, error) {
	cfg, err := loadConfig(e, args, modeServe)
	if err != nil {
		return nil, nil, nil, err
	}
	db, err := openDatabase(ctx, cfg.DatabaseURL, e.wait())
	if err != nil {
		return nil, nil, nil, err
	}
	fail := func(err error) (*Config, *database, *keySet, error) {
		db.close()
		return nil, nil, nil, err
	}
	s, err := db.schemas(ctx)
	if err != nil {
		return fail(err)
	}
	if err = s.match(); err != nil {
		return fail(fmt.Errorf("%w: run tensile-auth-server migrate with this binary first", err))
	}
	master, err := parseMasterKey(cfg.MasterKey)
	if err != nil {
		return fail(err)
	}
	if prepare {
		if err = db.prepareKeys(ctx, master, time.Now()); err != nil {
			return fail(err)
		}
	}
	ks, err := db.loadKeys(ctx, master)
	if err != nil {
		return fail(err)
	}
	return cfg, db, ks, nil
}

// runExport writes every sign-in record to one age-encrypted file.
func runExport(ctx context.Context, e Env, args []string) error {
	f, rest, err := takeFlags(args, []string{"out", "recipient", "recipients-file"}, []string{"skip-totp"})
	if err != nil {
		return err
	}
	recipients, err := exportRecipients(e, f)
	if err != nil {
		return err
	}
	out := f.one("out")
	if out == "-" && e.stdoutTerminal() {
		return errors.New("--out - would write the export to a terminal: redirect standard output to a file")
	}
	cfg, db, ks, err := openForTransfer(ctx, e, rest, false)
	if err != nil {
		return err
	}
	defer db.close()
	st, kind, err := transferStore(ctx, db)
	if err != nil {
		return err
	}
	var phrase string
	if len(recipients) == 0 {
		var r *age.ScryptRecipient
		if phrase, r, err = authexport.NewPassphrase(); err != nil {
			return err
		}
		recipients = []age.Recipient{r}
	}
	opts := authexport.Options{
		Recipients: recipients, TOTPKeys: ks.totpKeyring(time.Now()), SkipTOTP: f.bools["skip-totp"],
		RPID: cfg.RPID, Origins: cfg.Origins, Store: kind, Source: exportSource,
	}
	var counts authexport.Counts
	if out == "-" {
		if counts, err = authexport.Export(ctx, st, e.Stdout, opts); err != nil {
			return err
		}
	} else {
		if out == "" {
			out = "tensile-auth-export-" + time.Now().UTC().Format("20060102T150405Z") + ".jsonl.age"
		}
		if counts, err = exportToFile(ctx, st, out, opts); err != nil {
			return err
		}
		fmt.Fprintf(e.Stderr, "Wrote %s.\n", out)
	}
	fmt.Fprintf(e.Stderr, "Exported %d users and %d agents: %d addresses, %d passwords, %d passkeys, %d TOTP factors, %d recovery codes, and %d identities.\n",
		counts.Users, counts.Agents, counts.Emails, counts.Passwords, counts.Passkeys, counts.TOTP, counts.RecoveryCodes, counts.Identities)
	if phrase != "" {
		fmt.Fprintf(e.Stderr, "The file is encrypted with this passphrase, shown once. Store it apart from the file; age -d asks for it:\n%s\n", phrase)
	}
	return nil
}

// exportToFile exports to a new file at path, and deletes it when the
// export fails: an incomplete export holds credentials and no import
// accepts it.
func exportToFile(ctx context.Context, st authexport.Store, path string, o authexport.Options) (authexport.Counts, error) {
	file, err := authexport.CreateFile(path)
	if err != nil {
		return authexport.Counts{}, err
	}
	counts, err := authexport.Export(ctx, st, file, o)
	if cerr := file.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("writing %s: %w", path, cerr)
	}
	if err != nil {
		if rerr := os.Remove(path); rerr != nil {
			err = errors.Join(err, fmt.Errorf("deleting the incomplete file %s: %w", path, rerr))
		}
	}
	return counts, err
}

// exportRecipients reads --recipient and --recipients-file. Without
// either, a passphrase is generated, which someone must read: so
// standard input must be a terminal.
func exportRecipients(e Env, f cmdFlags) ([]age.Recipient, error) {
	var out []age.Recipient
	for _, r := range f.values["recipient"] {
		rs, err := age.ParsePostQuantumRecipients(strings.NewReader(r))
		if err != nil {
			return nil, fmt.Errorf("--recipient: %w", err)
		}
		out = append(out, rs...)
	}
	for _, path := range f.values["recipients-file"] {
		b, err := e.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("--recipients-file: %w", err)
		}
		rs, err := age.ParsePostQuantumRecipients(strings.NewReader(string(b)))
		if err != nil {
			return nil, fmt.Errorf("--recipients-file %s: %w", path, err)
		}
		out = append(out, rs...)
	}
	if len(out) == 0 && !e.stdinTerminal() {
		return nil, errors.New("export needs --recipient or --recipients-file when standard input isn't a terminal; without one it prints a passphrase that someone must read")
	}
	return out, nil
}

// runImport reads an export, or another product's export with --from,
// into this install.
func runImport(ctx context.Context, e Env, args []string) error {
	f, rest, err := takeFlags(args, []string{"from", "identity", "passphrase-file", "users", "mint-ids"}, []string{"dry-run", "merge", "drop-passkeys"})
	if err != nil {
		return err
	}
	switch from := f.one("from"); from {
	case "", "tensile":
	case authexport.SourceAuth0, authexport.SourceClerk, authexport.SourceSupabase:
		return runSourceImport(ctx, e, from, f, rest)
	default:
		return fmt.Errorf("--from %s isn't supported: use tensile, auth0, clerk, or supabase", from)
	}
	for _, name := range []string{"users", "mint-ids"} {
		if f.one(name) != "" {
			return fmt.Errorf("--%s applies only to --from auth0, clerk, or supabase", name)
		}
	}
	if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
		return errors.New("import needs the export file: tensile-auth-server import FILE")
	}
	path, rest := rest[0], rest[1:]
	ids, err := importIdentities(e, f)
	if err != nil {
		return err
	}
	in, err := os.Open(path) //nolint:gosec // G304: the operator names the file
	if err != nil {
		return err
	}
	defer in.Close()
	cfg, db, ks, err := openForTransfer(ctx, e, rest, !f.bools["dry-run"])
	if err != nil {
		return err
	}
	defer db.close()
	st, _, err := transferStore(ctx, db)
	if err != nil {
		return err
	}
	rep, err := authexport.Import(ctx, st, in, authexport.ImportOptions{
		Identities: ids, TOTPKeys: ks.totpKeyring(time.Now()), RPID: cfg.RPID,
		DropPasskeys: f.bools["drop-passkeys"], AcceptBcrypt: cfg.Passwords.AcceptBcrypt,
		Merge: f.bools["merge"], DryRun: f.bools["dry-run"], Source: exportSource,
	})
	if err != nil {
		return importErr(err)
	}
	printImport(e.Stderr, &rep, f.bools["dry-run"])
	return nil
}

// importErr adds what the operator can do to an import's refusal.
func importErr(err error) error {
	switch {
	case errors.Is(err, auth.ErrTargetNotEmpty):
		return fmt.Errorf("%w: this install has sign-in records; import into an empty install, or pass --merge to skip the records that exist", err)
	case errors.Is(err, authexport.ErrPasswordHash) && strings.Contains(err.Error(), "AcceptBcrypt is off"):
		return fmt.Errorf("%w: set passwords.accept_bcrypt to true to import bcrypt hashes", err)
	}
	return err
}

// runSourceImport reads another product's export files into this
// install. The files are as the product writes them, not encrypted, and
// the command never connects to the product.
func runSourceImport(ctx context.Context, e Env, from string, f cmdFlags, rest []string) error {
	path, users, rest, err := sourceArgs(from, f, rest)
	if err != nil {
		return err
	}
	mapping, dry := f.one("mint-ids"), f.bools["dry-run"]
	if mapping != "" {
		if _, serr := os.Stat(mapping); serr == nil {
			return fmt.Errorf("%w: %s", authexport.ErrFileExists, mapping)
		}
	}
	cfg, db, _, err := openForTransfer(ctx, e, rest, !dry)
	if err != nil {
		return err
	}
	defer db.close()
	st, _, err := transferStore(ctx, db)
	if err != nil {
		return err
	}
	plan, err := readSource(from, path, users, authexport.SourceOptions{
		AcceptBcrypt: cfg.Passwords.AcceptBcrypt, MintIDs: mapping != "", Merge: f.bools["merge"], Source: exportSource,
	})
	if err != nil {
		return importErr(err)
	}
	if dry {
		if err = plan.DryRun(ctx, st); err != nil {
			return importErr(err)
		}
		printPlan(e.Stderr, plan, nil, true)
		return nil
	}
	res, err := storePlan(ctx, st, plan, mapping)
	if err != nil {
		return importErr(err)
	}
	printPlan(e.Stderr, plan, &res, false)
	if mapping != "" {
		fmt.Fprintf(e.Stderr, "Wrote the ID mapping to %s.\n", mapping)
	}
	return nil
}

// sourceArgs checks the flags of an import from another product, and
// returns the source file, Auth0's bulk user export, and the remaining
// arguments.
func sourceArgs(from string, f cmdFlags, rest []string) (path, users string, _ []string, _ error) {
	for _, name := range []string{"identity", "passphrase-file"} {
		if f.one(name) != "" {
			return "", "", nil, fmt.Errorf("--%s applies only to --from tensile: another product's export isn't encrypted", name)
		}
	}
	if f.bools["drop-passkeys"] {
		return "", "", nil, errors.New("--drop-passkeys applies only to --from tensile: no other product's export has passkeys")
	}
	users = f.one("users")
	if users != "" && from != authexport.SourceAuth0 {
		return "", "", nil, errors.New("--users applies only to --from auth0, for its bulk user export")
	}
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		path, rest = rest[0], rest[1:]
	}
	switch {
	case path == "" && users == "" && from == authexport.SourceAuth0:
		return "", "", nil, errors.New("import --from auth0 needs the password hash export, --users with the bulk user export, or both: tensile-auth-server import --from auth0 HASHES.jsonl --users USERS.json")
	case path == "" && users == "":
		return "", "", nil, fmt.Errorf("import needs the export file: tensile-auth-server import --from %s FILE", from)
	}
	return path, users, rest, nil
}

// storePlan writes the ID mapping to a new file at mapping, unless it is
// empty, and then stores the plan, so a stored import always has its
// mapping. A refused import deletes the mapping.
func storePlan(ctx context.Context, st authexport.Store, plan *authexport.Plan, mapping string) (auth.ImportResult, error) {
	if mapping != "" {
		if err := writeMapping(mapping, plan); err != nil {
			return auth.ImportResult{}, err
		}
	}
	res, err := plan.Import(ctx, st)
	if err != nil && mapping != "" {
		if rerr := os.Remove(mapping); rerr != nil {
			err = errors.Join(err, fmt.Errorf("deleting the mapping file %s: %w", mapping, rerr))
		}
	}
	return res, err
}

// readSource opens and reads the source files of an import. path is
// empty only for Auth0 with users set.
func readSource(from, path, users string, o authexport.SourceOptions) (*authexport.Plan, error) {
	var readers []io.Reader // the hashes or the CSV file, then Auth0's bulk export
	for _, p := range []string{path, users} {
		if p == "" {
			readers = append(readers, nil)
			continue
		}
		file, err := os.Open(p) //nolint:gosec // G304: the operator names the file
		if err != nil {
			return nil, err
		}
		defer file.Close() //nolint:gocritic // at most 2 files, closed when the read returns
		readers = append(readers, file)
	}
	switch from {
	case authexport.SourceClerk:
		return authexport.ReadClerk(readers[0], o)
	case authexport.SourceSupabase:
		return authexport.ReadSupabase(readers[0], o)
	default:
		return authexport.ReadAuth0(readers[0], readers[1], o)
	}
}

// writeMapping writes the plan's ID mapping to a new file at path.
func writeMapping(path string, plan *authexport.Plan) error {
	file, err := authexport.CreateFile(path)
	if err != nil {
		return err
	}
	err = plan.WriteIDs(file)
	if serr := file.Sync(); err == nil {
		err = serr
	}
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		if rerr := os.Remove(path); rerr != nil {
			err = errors.Join(err, rerr)
		}
		return fmt.Errorf("writing the mapping file %s: %w", path, err)
	}
	return nil
}

// printPlan says what an import from another product read, stored, and
// left out. res is nil for a dry run.
func printPlan(w io.Writer, p *authexport.Plan, res *auth.ImportResult, dry bool) {
	c := p.Counts
	verb := "Imported"
	if dry {
		verb = "The dry run would import"
	}
	fmt.Fprintf(w, "Read %d users from %s. %s %d users: %d addresses, %d passwords, and %d identities.\n",
		p.Read, p.Source, verb, c.Users, c.Emails, c.Passwords, c.Identities)
	if p.WithoutPassword > 0 {
		fmt.Fprintf(w, "%d people have no password that the library verifies; they reset it by email.\n", p.WithoutPassword)
	}
	if p.DroppedIdentities > 0 {
		fmt.Fprintf(w, "Left out %d identities from providers other than Google and GitHub.\n", p.DroppedIdentities)
	}
	if p.DroppedTOTP > 0 {
		fmt.Fprintf(w, "Left out %d TOTP factors; those people enroll again.\n", p.DroppedTOTP)
	}
	if n := len(p.Skipped); n > 0 {
		fmt.Fprintf(w, "Skipped %d users:\n", n)
		for _, s := range p.Skipped {
			fmt.Fprintf(w, "  %v\n", s)
		}
	}
	if res != nil && len(res.Skipped) > 0 {
		fmt.Fprintf(w, "Skipped %d records that exist:\n", len(res.Skipped))
		for _, cf := range res.Skipped {
			fmt.Fprintf(w, "  %v\n", cf)
		}
	}
}

// printImport says what an import read, dropped, and skipped.
func printImport(w io.Writer, rep *authexport.ImportReport, dry bool) {
	c := rep.File
	verb := "Imported"
	if dry {
		verb = "The dry run checked"
	}
	fmt.Fprintf(w, "%s %d users and %d agents: %d addresses, %d passwords, %d passkeys, %d TOTP factors, %d recovery codes, and %d identities.\n",
		verb, c.Users, c.Agents, c.Emails, c.Passwords, c.Passkeys, c.TOTP, c.RecoveryCodes, c.Identities)
	if rep.DroppedPasskeys > 0 {
		fmt.Fprintf(w, "Left out %d passkeys for another relying party ID; those people register a passkey again.\n", rep.DroppedPasskeys)
	}
	if n := len(rep.Stored.Skipped); n > 0 {
		fmt.Fprintf(w, "Skipped %d records that exist:\n", n)
		for _, cf := range rep.Stored.Skipped {
			fmt.Fprintf(w, "  %v\n", cf)
		}
	}
}

// importIdentities reads --identity and --passphrase-file, or prompts for
// the passphrase on a terminal.
func importIdentities(e Env, f cmdFlags) ([]age.Identity, error) {
	var out []age.Identity
	if path := f.one("identity"); path != "" {
		b, err := e.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("--identity: %w", err)
		}
		ids, err := age.ParseIdentities(strings.NewReader(string(b)))
		if err != nil {
			return nil, fmt.Errorf("--identity %s: %w", path, err)
		}
		out = append(out, ids...)
	}
	var phrase string
	if path := f.one("passphrase-file"); path != "" {
		b, err := e.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("--passphrase-file: %w", err)
		}
		phrase = strings.TrimSpace(string(b))
	} else if len(out) == 0 {
		if !e.stdinTerminal() || e.ReadPassword == nil {
			return nil, errors.New("import needs --identity or --passphrase-file when standard input isn't a terminal")
		}
		fmt.Fprint(e.Stderr, "Passphrase: ")
		b, err := e.ReadPassword()
		fmt.Fprintln(e.Stderr)
		if err != nil {
			return nil, fmt.Errorf("reading the passphrase: %w", err)
		}
		phrase = strings.TrimSpace(string(b))
	}
	if phrase != "" {
		id, err := age.NewScryptIdentity(phrase)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// countBcrypt counts the password hashes imported as bcrypt and not yet
// replaced with Argon2id.
func (db *database) countBcrypt(ctx context.Context) (int, error) {
	const q = "SELECT count(*) FROM auth_passwords WHERE hash LIKE '$2%'"
	var n int
	var err error
	if db.kind == dbPostgres {
		err = db.pool.QueryRow(ctx, q).Scan(&n)
	} else {
		err = db.sql.QueryRowContext(ctx, q).Scan(&n)
	}
	return n, err
}

// reportBcrypt tells the operator how many bcrypt hashes remain, and
// warns when some remain while passwords.accept_bcrypt is off, because
// those people can't sign in with their passwords.
func reportBcrypt(ctx context.Context, cfg *Config, db *database, w io.Writer) error {
	s, err := db.schemas(ctx)
	if err != nil || s.match() != nil {
		return err // nothing to count before the schema is current
	}
	n, err := db.countBcrypt(ctx)
	if err != nil {
		return fmt.Errorf("counting bcrypt password hashes: %w", err)
	}
	fmt.Fprintf(w, "%d bcrypt password hashes remain; each is replaced with Argon2id on its owner's next sign-in.\n", n)
	if n > 0 && !cfg.Passwords.AcceptBcrypt {
		fmt.Fprintf(w, "Warning: passwords.accept_bcrypt is off, so those %d people can't sign in with their passwords. Set passwords.accept_bcrypt to true.\n", n)
	}
	return nil
}
