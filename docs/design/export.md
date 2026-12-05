# Design: export and import

This is the design for leaving in one command:

- Export users, password hashes, passkeys, TOTP secrets, and recovery
  codes with one command.
- Import a tensile-auth export, and imports from Auth0, Clerk, and
  Supabase.

It adds no screens.

## Summary

- **One file.** An export is one versioned JSON Lines file, encrypted
  with [age](https://age-encryption.org/v1). Each line is one user with
  every sign-in method nested in it.
- **Everything a person signs in with is in it.** Addresses, password
  hashes, passkey credentials, TOTP secrets, recovery code hashes,
  external identities, and agents. Sessions, tokens, and the audit log
  are not.
- **TOTP secrets leave in the clear, inside the encrypted file.** A
  sealed secret is useless without the key ring, which is lock-in. Import
  seals each secret under the target's key ring.
- **The command line only.** `tensile-auth-server export` reads the
  database directly. No HTTP route returns credentials.
- **bcrypt is verified, never created.** `password` accepts a bcrypt hash
  when the application opts in, and replaces it with Argon2id on the
  first correct sign-in.
- **Three import sources.** Auth0, Clerk, and Supabase. All
  three store bcrypt, so they share one verifier.

## Goals and non-goals

Goals:

- `tensile-auth-server export` writes a file from which another install,
  or another product, can sign every person in.
- Importing that file into an empty install signs every person in with
  the same password, passkey, TOTP code, recovery code, and external
  identity, as the same user ID.
- The file is documented well enough to convert with `jq`: PHC strings,
  COSE keys, base32 secrets, and RFC 3339 times.

Non-goals:

- **A backup.** To move or restore an install, back up the database and
  the master key. Export is for leaving, and for changing the store kind,
  for example from SQLite to Postgres.
- **Exporters for other products' import formats.** The format is
  documented; a guide shows the `jq` conversion for Auth0's bulk import.
- **Live sync or incremental export.**

## The store interface

No store method lists factors across users, and `Store.ListUsers`
returns only users with a session or an agent. Export adds one optional
interface in the root package:

    // TransferStore reads and writes every sign-in record, for export
    // and import. Implementations must pass storetest.RunTransfer.
    type TransferStore interface {
        // ExportUsers calls fn once for each user who has an address, a
        // password, a passkey, a TOTP factor, a recovery code, or an
        // identity, in user ID order, inside one read-only snapshot.
        ExportUsers(ctx context.Context, fn func(UserExport) error) error
        // ExportAgents calls fn for each claimed agent, in ID order, in
        // the same kind of snapshot.
        ExportAgents(ctx context.Context, fn func(Agent) error) error
        // ImportUsers stores users and agents in one transaction and
        // appends ev. It stores nothing when any record conflicts,
        // unless skip is set; then it returns the conflicts.
        ImportUsers(ctx context.Context, in Import, ev Event) (ImportResult, error)
    }

`pgstore` reads in a `REPEATABLE READ, READ ONLY` transaction, and
`sqlitestore` reads in one read transaction, so an export taken while
the server runs is consistent. `memstore` implements the interface for
tests. `cachestore` implements it when the store it wraps does.

## The file format

The file name ends in `.jsonl.age`. Decrypted, it is UTF-8 JSON Lines:
one JSON object per line, at most 1 MiB per line. Binary values are
base64url without padding. Times are RFC 3339 in UTC.

| Line | `type` | Contents |
|---|---|---|
| First | `header` | `format` (`tensile-auth-export`), `version` (`1`), `created_at`, `library_version`, `store` (`postgres` or `sqlite`), `rp_id`, and `origins` |
| Middle | `user` | One user. See the next table |
| Middle | `agent` | `id`, `owner`, `name`, `scopes`, `created_at`, `disabled_at`, `claimed_type`, `type_verified`, and `claimed_at` |
| Last | `end` | `users`, `agents`, and a count of each nested record |

A `user` line holds:

| Field | Contents |
|---|---|
| `id` | The user ID, unchanged. The application's rows keep pointing at it |
| `email` | `key` (normalized), `address`, `created_at`, and `verified_at` |
| `password` | `hash` (a PHC string, or a bcrypt string that isn't upgraded yet), `version`, and `changed_at`; or `"invalidated": true` |
| `passkeys` | `user_handle`, and for each credential: `id`, `name`, `public_key` (COSE), `aaguid`, `transports`, `sign_count`, `backup_eligible`, `backup_state`, `prf`, `created_at`, `last_used_at`, `clone_warned_at`, and `data` |
| `totp` | `secret` (base32), `algorithm` (`SHA1`), `digits` (`6`), `period` (`30`), `last_step`, `created_at`, `confirmed_at`, and `disabled_at` |
| `recovery_codes` | SHA-256 hashes, hexadecimal, of each unused code as 24 uppercase Crockford base32 characters without dashes |
| `identities` | For each: `issuer`, `subject`, `created_at`, and `last_used_at` |

Rules:

- **Versioning.** A reader accepts its own major version, ignores
  unknown fields, and refuses an unknown `type`, because an unknown
  record may hold credentials that would be dropped without notice.
- **Passkey `data`.** `data` is the credential as `passkey` stores it.
  Import uses `data` when the header's format is `tensile-auth-export`,
  and the documented fields otherwise. Other products read the
  documented fields.
- **`last_step` travels.** A TOTP code used before the export is refused
  after the import.
- **Unconfirmed TOTP factors and unclaimed agents are left out.** Both
  expire on their own.
- **The `end` line is required.** A file without it, or with counts that
  differ from the lines read, is refused whole.

### What is not in the file

| Left out | Why |
|---|---|
| Sessions, personal access tokens, OAuth tokens, and agent sessions | They are bearer credentials that rotate. A copy is stale within minutes, replaying one trips reuse detection and revokes the tree, no other product can read them, and a leaked file would carry live access. People sign in again after a move; agents delegate again |
| The audit log | Its hash chain belongs to the install. Read it through `Service.Events` or the admin API |
| Ceremonies, rate limits, DPoP replay state, and known-device tokens | Short-lived state |
| The server's keys, app keys, administrators, and configuration | They belong to the install, not to a person |
| Names, avatars, and profile data | The library owns no users. The application exports its own rows |

## Security

An export holds every credential. Each rule below gets a named test and
a row in the invariants table in `ARCHITECTURE.md`.

| Question | Decision |
|---|---|
| Is it encrypted? | Always, with age (`filippo.io/age`). There is no plaintext flag |
| With what? | `--recipient` takes an age public key, for automation. Without one, on a terminal, the command generates a 128-bit passphrase and prints it once. Nobody chooses a passphrase, so none is weak. Stock `age -d` opens the file |
| Who may run it? | Whoever can run the binary with the database URL and the master key: that person can read every row already. There is no admin API route, so a stolen administrator session never yields the hashes and TOTP secrets |
| Is it audited? | Yes. `export_started` is recorded before the first byte is written, and `users_exported` after the last, with `Count` set to the users, `Source` set to `cli`, and `Detail` set to the recipients' fingerprints. If the first event can't be written, the export stops. Both raise an admin alert. Import records `users_imported` in the same transaction as the rows |
| Does it need a confirmation? | No prompt. Export changes nothing, and naming a recipient or reading the printed passphrase is the deliberate step. Import refuses a target that isn't empty, which is the confirmation that matters |
| How are TOTP secrets handled? | Export opens each secret with the key ring and writes it as base32. Import seals it under the target's primary key, bound to the user, as `totp` does. A secret that doesn't open stops the export, and the message says how many; `--skip-totp` leaves them out, and those people enroll again |

Export refuses when:

- there is no recipient and standard input isn't a terminal;
- the output is a terminal, or the output file exists (the file is
  created with mode `0600` and never overwritten);
- the master key is missing or wrong, or a TOTP secret doesn't open and
  `--skip-totp` isn't set;
- a migration is pending, or the schema is newer than the binary.

Import refuses when:

- the target has any address, password, passkey, TOTP factor, recovery
  code, or identity, unless `--merge` is set. With `--merge`, a record
  whose user ID, address, credential ID, or identity exists is skipped
  and reported, never overwritten or attached to another user;
- the header's `rp_id` differs from the target's, unless
  `--drop-passkeys` is set, because a passkey works only for its relying
  party ID;
- the major version is unknown, the `end` line is missing, or a count
  differs;
- a password hash doesn't parse, exceeds the limits in `password`, or is
  bcrypt while `passwords.accept_bcrypt` is off;
- two users in the file share a normalized address.

Import runs in one transaction: all rows or none. `--dry-run` runs
every check and prints the counts without writing.

## The commands

Both are subcommands of `tensile-auth-server`, beside `migrate` and
`keys`, so they run with `docker exec` and read the same configuration:
`database_url` (Postgres or `sqlite:///path`) and the master key.

    tensile-auth-server export [--out FILE] [--recipient KEY]...
                               [--recipients-file FILE] [--skip-totp]

    tensile-auth-server import FILE [--from SOURCE] [--identity FILE]
                               [--passphrase-file FILE] [--dry-run]
                               [--merge] [--drop-passkeys]

| Flag | Default |
|---|---|
| `--out` | `tensile-auth-export-<UTC time>.jsonl.age` in the working directory. `-` writes to standard output when it isn't a terminal |
| `--recipient`, `--recipients-file` | None: a passphrase is generated and printed once |
| `--from` | `tensile`. Also `auth0`, `clerk`, and `supabase` |
| `--identity`, `--passphrase-file` | None: the command prompts for the passphrase |

Both commands work the same on Postgres and SQLite, and while the server
runs. Export prints the counts from the `end` line to standard error.

An application that embeds the library, with no server, calls the same
code:

    err := authexport.Export(ctx, store, out, authexport.Options{
        Recipients: recipients, TOTPKeys: keys, RPID: "app.example.com",
    })

`authexport` holds the format, age, and the source readers. The root
package gains only `TransferStore` and its records, and stays free of
dependencies.

## Imports from other products

### bcrypt in `password`

`password` verifies only Argon2id. The change:

1. **Opt in.** `Config.AcceptBcrypt`, off by default; the server sets it
   from `passwords.accept_bcrypt`. With it off, a stored bcrypt hash is a
   server error, as an unparseable hash is, and never a match.
2. **Dispatch on the prefix.** `stored` returns a verifier: the
   Argon2id `phc`, or a bcrypt verifier for `$2a$`, `$2b$`, and `$2y$`,
   through `golang.org/x/crypto/bcrypt`, which the module requires
   already.
3. **Bound the cost.** A cost below 10 or above 14 is never computed, so
   a tampered row can't hold a CPU for minutes. Import refuses such rows.
4. **Share the gate.** bcrypt runs under the `MaxHashes` semaphore.
5. **Match the source's bytes.** Other products hash the password as
   typed. The verifier tries the form `password` checks first, then the
   bytes as typed when they differ: at most 2 computations. bcrypt's
   72-byte truncation is kept, so a long password still verifies.
6. **Rehash on success.** A bcrypt verifier is never `current`, so the
   existing `rehash` hashes the typed password with Argon2id and calls
   `RehashPassword`, which compares and swaps on the old hash. `Version`
   doesn't change, so known-device tokens keep working. `Verify` and
   `Change` take the same path.
7. **Never create.** No code path writes a bcrypt hash.

No store changes. `tensile-auth-server check` reports how many bcrypt
hashes remain, and warns when some remain with the setting off.

One deviation: a sign-in against a bcrypt hash takes a different time
than one against Argon2id or the dummy hash, so timing can show that an
address has an imported password that isn't upgraded. The limiter
bounds the probing, and the signal ends at that person's first sign-in.
`ARCHITECTURE.md` records it beside the "same work" rule.

### Sources

| Source | Input | What comes across |
|---|---|---|
| Auth0 | The password hash export from a support ticket (JSON Lines with the address, `email_verified`, and a bcrypt `passwordHash`), and optionally the bulk user export for identities | Addresses, verified state, bcrypt hashes, and Google and GitHub identities. Auth0 exports no MFA secrets or passkeys; those people enroll again |
| Clerk | The dashboard's CSV export, which has `password_digest` and `password_hasher` | Addresses, verified state, and bcrypt hashes. Rows with another hasher come across without a password |
| Supabase | A CSV from a documented `COPY` of `auth.users` and `auth.identities` | Addresses, `email_confirmed_at`, bcrypt `encrypted_password`, and Google and GitHub identities |

Rules for every source:

- **The source's user ID is kept**, for example `auth0|64f0…`, so the
  application's foreign keys keep working. `--mint-ids` assigns `usr_`
  IDs and writes a mapping file.
- **A source without the hash file imports addresses only.** Those
  people reset their password by email.
- **Nothing is matched by address.** Two source rows with the same
  normalized address are both skipped and reported.
- **Blocked users are skipped and reported.**
- **The importer reads files.** It never connects to the other product.

Clerk and Supabase are the 2 extra sources because both store bcrypt, so
they cost one file reader each, and their users build the Next.js apps
the SDK targets. Firebase needs its modified scrypt and per-project
signer parameters, Keycloak needs PBKDF2 and serves a different
audience, and Ory Kratos is self-hosted and open source already. Each
waits for a request.

## Testing the round trip

`authexport: TestRoundTripSignsEveryoneIn` runs for each pair of source
and target store (memstore, SQLite, and Postgres):

1. Seed the source through the real packages: a password only; a
   password and TOTP; a passkey from `virtualwebauthn` with recovery
   codes; an identity only; an unverified address; an invalidated
   password; a locked TOTP factor; a bcrypt hash that isn't upgraded;
   and an agent.
2. Export with key ring A. Decrypt with `age.Decrypt` directly, to prove
   a stock tool opens the file.
3. Import into an empty target with key ring B.
4. Sign each person in on the target through `password.SignIn`,
   `totp.Verify`, the passkey ceremony with the same authenticator,
   `recovery.Redeem`, and `IdentityByKey`. Each returns the same user ID.
5. Check the refusals survive: a wrong password, a TOTP code at or
   before `last_step`, a used recovery code, the invalidated password,
   and the locked factor all still fail.
6. Export the target. Apart from `created_at`, the plaintext equals the
   first export byte for byte.

Also:

- `testdata/export_v1.jsonl` is a golden file; a format change fails
  the test until the version is raised.
- `storetest.RunTransfer` checks the snapshot, the ordering, the
  all-or-nothing import, and the conflict rules on every store.
- A fuzz target parses stored hashes and export lines.
- A server test exports from SQLite and imports into the Postgres
  container that `just ci` starts.
- Each source has a fixture file and a test that signs its users in with
  known passwords, then finds an Argon2id hash stored.

## What not to do, and the risks

Don't:

- add an HTTP export route, a plaintext flag, or a passphrase the
  operator chooses;
- export sessions or tokens, or keep sessions alive across a move;
- wrap bcrypt in Argon2id at import. It closes the weak-hash-at-rest
  gap, but adds a third hash form. Revisit it with a `--expire-bcrypt-after` setting that invalidates hashes nobody
  upgraded;
- link accounts by address during an import;
- write a second binary, or exporters for each competitor.

Risks:

| Risk | Mitigation |
|---|---|
| The file is a full credential dump, and it outlives the command | Always encrypted, mode `0600`, never overwritten, audited with an alert. The guide says to delete it after the move |
| TOTP secrets are in the clear inside the file | The same encryption; `--skip-totp` for operators who prefer re-enrolment |
| bcrypt hashes of people who never return stay weaker at rest | `check` reports the count; the expiry setting above is the follow-up |
| The Auth0, Clerk, and Supabase field names are from their documentation, not from real files | Confirm each against one real export; unknown columns stop the import instead of being guessed |
| Passkey `data` follows `go-webauthn`'s JSON | The golden file catches a change, and the documented fields are the fallback |
| A large import holds one long transaction | Acceptable up to about 1,000,000 users; batching waits for a report |
| `filippo.io/age` is a dependency | It is maintained, BSD-licensed, and audited, and it lives only in `authexport` |

## Implementation notes

### The library and the format

The library differs from the text above in these ways:

- **`Export` returns the counts.** Its signature is
  `Export(ctx, store, out, Options) (Counts, error)`, so the command can
  print the counts from the `end` line without decrypting the file.
- **`authexport.Store`** is `auth.TransferStore` plus `RecordEvent`, which
  records `export_started` and `users_exported`. `CreateFile` creates the
  output with mode `0600` and returns `ErrFileExists` for an existing
  path. `NewPassphrase` generates the 128-bit passphrase and its age
  recipient. The command calls all three.
- **A TOTP secret that doesn't open.** `Export` keeps reading to count
  every such secret, writes nothing more, and returns `ErrTOTPKeys` with
  the count. The output is incomplete, so no import accepts it; the
  command deletes it.
- **Passkey `data`** is base64url, like every other binary value, so it
  round-trips byte for byte. Import also refuses a credential whose `data`
  holds another ID or public key than its documented fields.
- **An address key must be the normalized address.** Import refuses a
  `key` that isn't `password.NormalizeEmail(address)`, so a key can't hide
  a duplicate address.
- **The relying party check is on the header.** Import refuses a header
  `rp_id` that differs from the target's, even for a file without
  passkeys, unless `DropPasskeys` is set.
- **The round trip compares exports before the sign-ins.** Step 6 runs
  right after the import, because the sign-ins in step 4 change records:
  the bcrypt hash is upgraded, the TOTP step and the passkey sign count
  advance, and a recovery code is spent. The test sets the header's
  `store` the same on both sides; a real move between store kinds changes
  it.
- **Merging.** With `Merge`, a user is skipped whole when any of its keys
  exists: its ID, address, user handle, credential ID, recovery code
  hash, or identity. `pgstore` serializes imports with an advisory lock
  and turns a unique violation from a concurrent sign-up into
  `auth.ErrImportConflict`.
- **`filippo.io/age` v1.3.2** brings `filippo.io/hpke`, by the same
  author, for age's hybrid post-quantum recipients.
- **Agents belong to users of the file.** Import refuses a file whose
  agent names an owner that isn't a user in the file, and a store stores
  an agent only for an owner that the same import stored. With `Merge`,
  an agent whose owner existed or was skipped is skipped and reported as
  `auth.ConflictOwner`, so a crafted file can't attach an agent to an
  existing account. `auth.CheckImportedAgent` applies `CreateAgent`'s
  name and scope rules. It doesn't cap scopes by the owner's: the library
  stores no scopes for a user, and `Delegate` grants a session only
  scopes that both the owner's session and the agent hold.

### The server commands

The server commands differ from the text above in these ways:

- **The commands need a current schema.** `export` and `import` refuse a
  database whose library or server schema isn't exactly the binary's, so
  run `tensile-auth-server migrate` first. `import`, except with
  `--dry-run`, writes the key-check value and the first keys when the
  install has none, as the first `serve` does, so an import into a fresh
  install can seal TOTP secrets.
- **The passphrase is printed to standard error**, after the counts, so
  `--out -` can write the file to standard output.
- **`--out -`** is refused when standard output is a terminal. A named
  file is created with `CreateFile`, so a path that exists, including a
  terminal device, is refused, and an export that fails after creating
  the file deletes it.
- **`check`** prints how many bcrypt hashes remain, counted with one query
  on `auth_passwords`, and a warning when some remain while
  `passwords.accept_bcrypt` is off.
- **Alerts.** `export_started` and `users_exported` each raise a
  high-severity admin alert of the same kind.

### Imports from other products

The imports from other products differ from the text above in these ways:

- **The field names are from documentation, not from real files.**
  Each reader knows only the columns and fields that the products'
  documentation names, and stops at any other with `ErrUnknownField`.
  Check each reader against one real export when you can: Auth0's
  password hash export and a users-exports job with the `identities`
  field, including the fields of each identity; Clerk's dashboard CSV,
  including the separator in `verified_email_addresses`; and the output
  of `SupabaseCopy` on a current Supabase project. Change a reader only
  with a fixture that holds the real column names and made-up users.
- **Reading and storing are 2 steps.** `ReadAuth0`, `ReadClerk`, and
  `ReadSupabase` return an `authexport.Plan` with the counts, the users
  skipped and why, and the minted IDs. `Plan.Import` stores it through
  `ImportUsers`, `Plan.DryRun` runs the empty-target check, and
  `Plan.WriteIDs` writes the mapping. The command writes the mapping
  before it stores the users, so a stored import always has it, and
  deletes the mapping when the store refuses the import.
- **The flags.** `--mint-ids FILE` names the mapping file, which is
  created with `CreateFile` and never overwritten; a dry run writes no
  mapping. For Auth0, `FILE` is the password hash export and `--users`
  names the bulk user export; either may be left out. The source files
  aren't encrypted, so `--identity`, `--passphrase-file`, and
  `--drop-passkeys` apply only to `--from tensile`. `--merge` works for
  every source.
- **A hash that doesn't check refuses the whole file**, as in a
  tensile-auth import: a bcrypt hash while `passwords.accept_bcrypt` is
  off, or one with a cost outside 10 to 14. Clerk and Supabase hashes
  that aren't bcrypt, including Argon2id, come across as no password.
- **Identities.** Two users with the same Google or GitHub identity are
  both skipped, as two users with one address are. An identity from
  another provider, for example Apple, is left out and counted in
  `Plan.DroppedIdentities`; the user comes across with the rest. A user
  with an identity and no address comes across with the identity only.
- **Times that sources don't give.** No source says when an address was
  verified, so `verified_at` is the import's time. A record without a
  creation time gets the import's time too.
- **Auth0.** The two exports are joined by user ID. A user whose
  exports give different addresses is skipped as `exports_disagree`.
  The bulk export is read gzipped or not, because Auth0 serves it
  gzipped. An identity's `user_id` may be a number, as GitHub's is.
- **Clerk.** `totp_secret` is left out and counted in
  `Plan.DroppedTOTP`. The CSV file has no column for banned users, so
  the guide tells the operator to remove them first.
- **Supabase.** `SupabaseCopy` adds `banned_until` and `deleted_at`, so
  banned and deleted users are skipped, and puts each user's identities
  in one JSON column, so one file holds both tables.
- **The audit event.** `users_imported` from a source has `Detail` set
  to the source's name.
