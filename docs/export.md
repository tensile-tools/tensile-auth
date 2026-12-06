# Leave in one command

This guide moves every person who signs in to your install to another
install, another store kind, or another product, and brings people in
from Auth0, Clerk, and Supabase. It ends with the reference for the
export file format. The design is in
[`design/export.md`](design/export.md).

- To leave, run `tensile-auth-server export`. The file holds addresses,
  password hashes, passkeys, TOTP secrets, recovery codes, external
  identities, and agents.
- To arrive, run `tensile-auth-server import`, with `--from auth0`,
  `--from clerk`, or `--from supabase` for another product's files.

An export isn't a backup. To move or restore an install, back up the
database and the master key.

## Export

Run the command where the server runs, with the same configuration:

```sh
tensile-auth-server export --recipient age1pq1…
```

| Flag | What it does |
|---|---|
| `--out FILE` | Writes to `FILE`. The default is `tensile-auth-export-<UTC time>.jsonl.age` in the working directory. `-` writes to standard output, which must not be a terminal |
| `--recipient KEY` | Encrypts to a post-quantum [age](https://age-encryption.org/v1) public key (`age1pq1…`, from `age-keygen` 1.4 or later). Repeat it for more recipients. A classic X25519 key (`age1…`) is refused |
| `--recipients-file FILE` | Reads post-quantum age recipients from `FILE`, one for each line |
| `--skip-totp` | Leaves TOTP factors out. Those people enroll again |

Without a recipient, on a terminal, the command generates a 128-bit
passphrase and prints it once, to standard error. Store it apart from
the file. `age -d` asks for it.

The command:

- always encrypts the file; there is no plaintext export;
- creates the file with mode `0600`, never overwrites one, and deletes
  it when the export fails;
- records `export_started` and `users_exported` in the audit log, each
  with a high-severity admin alert;
- refuses a database whose schema isn't the binary's: run
  `tensile-auth-server migrate` first.

Delete the file after the move. It holds every credential of every
person.

## Import a tensile-auth export

Import into an empty install whose schema is current:

```sh
tensile-auth-server import tensile-auth-export-20261201T120000Z.jsonl.age --identity key.txt
```

| Flag | What it does |
|---|---|
| `--identity FILE` | Decrypts with the age identity in `FILE` |
| `--passphrase-file FILE` | Decrypts with the passphrase in `FILE`. Without this flag or `--identity`, the command asks for the passphrase on a terminal |
| `--dry-run` | Runs every check, prints the counts, and stores nothing |
| `--merge` | Imports into an install that has sign-in records. A user whose ID, address, passkey, recovery code, or identity exists is skipped and reported, never overwritten or attached to another user |
| `--drop-passkeys` | Imports a file made for another passkey relying party ID, without its passkeys. Those people register a passkey again |

The import stores every record in one transaction, or nothing. It
refuses:

- an install that has sign-in records, unless you pass `--merge`;
- a file whose relying party ID differs from the install's, unless you
  pass `--drop-passkeys`;
- an unknown major version, a missing `end` line, or counts that differ
  from the lines read;
- a password hash that doesn't parse, or a bcrypt hash while
  `passwords.accept_bcrypt` is off;
- two users who share a normalized address.

TOTP secrets are sealed under the install's own keys. People sign in as
the same user ID, with the same password, passkey, TOTP code, recovery
code, and external identity. Sessions and tokens don't move: people
sign in again, and agents are delegated again.

## Import from another product

The importer reads the files that the other product gives you. It
never connects to the product.

```sh
tensile-auth-server import --from auth0 password-hashes.jsonl --users users.json
tensile-auth-server import --from clerk users.csv
tensile-auth-server import --from supabase supabase-users.csv
```

Before you import, set `passwords.accept_bcrypt` to `true`. All three
products store bcrypt hashes. The library verifies a bcrypt hash with a
cost from 10 to 14 and replaces it with Argon2id at the person's first
sign-in. `tensile-auth-server check` reports how many bcrypt hashes
remain.

| Flag | What it does |
|---|---|
| `--users FILE` | For Auth0 only: the bulk user export |
| `--mint-ids FILE` | Gives each user a new `usr_` ID instead of the product's, and writes `source_id,user_id` rows to `FILE`, a new file with mode `0600`, before it stores the users |
| `--dry-run` | Reads and checks the files, prints what it would import, and stores nothing. It writes no mapping |
| `--merge` | Imports into an install that has sign-in records. A user whose address or identity exists is skipped and reported |

Every source follows these rules:

- **The product's user ID is kept**, for example `auth0|64f0…`, so your
  application's rows keep pointing at it. Pass `--mint-ids` for new IDs.
- **Nothing is matched by address.** Two users with the same normalized
  address are both skipped and reported, and so are two users with the
  same Google or GitHub account.
- **Blocked, banned, and deleted users are skipped and reported.**
- **An unknown column or field stops the import.** The importer doesn't
  guess what an unknown value holds. If a product adds a column, remove
  it from the file, or ask for the importer to read it.
- **From Auth0 and Supabase, Google and GitHub identities come across.**
  Other providers' identities are left out and counted. Clerk's export
  has no identities, so none come across from Clerk.
- **A person without a bcrypt hash comes across without a password.**
  They reset it by email. From Auth0 or Supabase, they can also sign in
  with Google or GitHub.
- **No product exports passkeys or TOTP secrets that the importer
  reads.** Those people enroll again.

The command prints what it read, what it stored, and each user it
skipped, with the reason: `blocked`, `deleted`, `shared_address`,
`shared_identity`, `invalid_address`, `nothing_to_sign_in_with`, or
`exports_disagree`.

### Auth0

Auth0 gives you two files:

1. **The password hash export.** Ask Auth0's support for it. It is a
   JSON Lines file with one line for each database user, with the
   fields `_id`, `email`, `email_verified`, `passwordHash`,
   `password_set_date`, `tenant`, `connection`, and `_tmp_is_unique`.
2. **The bulk user export**, optional. Start a users-exports job with
   the Management API, in the `json` format, with exactly these fields:

   ```json
   {
     "format": "json",
     "fields": [
       {"name": "user_id"},
       {"name": "email"},
       {"name": "email_verified"},
       {"name": "blocked"},
       {"name": "created_at"},
       {"name": "identities"}
     ]
   }
   ```

   Download the file the job links to. The importer reads it gzipped or
   not.

Without the bulk export, the importer imports the database users of the
hash export, and can't see who is blocked. Without the hash export, it
imports addresses and identities, and people reset their passwords by
email.

A database user's ID is `auth0|` followed by the hash export's
`_id.$oid`. An identity with the provider `google-oauth2` becomes a
Google identity, and `github` a GitHub identity. A user whose two
exports give different addresses is skipped as `exports_disagree`.

### Clerk

Export the users as CSV from the Clerk dashboard. The importer reads
these columns: `id`, `first_name`, `last_name`, `username`,
`primary_email_address`, `primary_phone_number`,
`verified_email_addresses`, `unverified_email_addresses`,
`verified_phone_numbers`, `unverified_phone_numbers`, `totp_secret`,
`password_digest`, and `password_hasher`.

- The address is `primary_email_address`. It is verified when
  `verified_email_addresses` lists it.
- A `password_digest` whose `password_hasher` is `bcrypt` comes across.
  A user with another hasher comes across without a password.
- Names, usernames, and phone numbers stay behind. The library owns no
  profiles; copy them into your application's own rows.
- `totp_secret` stays behind. Those people enroll again.
- A user without an address is skipped as `nothing_to_sign_in_with`.
- The file has no column for banned users. Remove them from the file
  before you import it.

### Supabase

Run this statement against your project's database, with `psql` and
the connection string from the dashboard:

```sh
psql "$SUPABASE_DB_URL" -c "COPY (
  SELECT
    u.id,
    u.email,
    u.encrypted_password,
    u.email_confirmed_at,
    u.created_at,
    u.banned_until,
    u.deleted_at,
    coalesce(
      (SELECT json_agg(json_build_object('provider', i.provider, 'provider_id', i.provider_id)
                       ORDER BY i.provider, i.provider_id)
         FROM auth.identities i
        WHERE i.user_id = u.id AND i.provider <> 'email'),
      '[]') AS identities
  FROM auth.users u
  ORDER BY u.id
) TO STDOUT WITH (FORMAT csv, HEADER)" > supabase-users.csv
```

The statement is also `authexport.SupabaseCopy`.

- Each user keeps the UUID from `auth.users`.
- The address is verified when `email_confirmed_at` is set.
- A bcrypt `encrypted_password` comes across.
- An identity with the provider `google` becomes a Google identity, and
  `github` a GitHub identity.
- A user whose `banned_until` is after the import is skipped as
  `blocked`, and a user with `deleted_at` as `deleted`.
- Multi-factor factors in `auth.mfa_factors` stay behind. Those people
  enroll again.

## Move to Auth0

The format is documented, so `jq` converts an export to the JSON file
that Auth0's bulk user import reads:

```sh
age -d -i key.txt tensile-auth-export-20261201T120000Z.jsonl.age > export.jsonl
jq -s '[ .[]
  | select(.type == "user" and .email != null)
  | {user_id: .id, email: .email.address, email_verified: (.email.verified_at != null)}
    + (if .password.hash then {custom_password_hash: {
        algorithm: (if (.password.hash | startswith("$argon2")) then "argon2" else "bcrypt" end),
        hash: {value: .password.hash}}} else {} end)
    + (if .totp and .totp.disabled_at == null then {mfa_factors: [{totp: {secret: .totp.secret}}]} else {} end)
]' export.jsonl > auth0-users.json
rm export.jsonl
```

- Users without an address stay behind, because Auth0's database
  connections sign in by address.
- Auth0 adds `auth0|` to each `user_id`.
- The library hashes the NFC form of a password, and Auth0 hashes the
  bytes as typed. A person who types a password that isn't in NFC, for
  example with a combining accent, resets it after the move.
- Passkeys, recovery codes, and agents don't convert.
- Auth0 limits the size of one import file. Split a large array into
  several files.

Delete `auth0-users.json` after the import. It holds password hashes
and TOTP secrets in the clear.

## Embed it without the server

An application that embeds the library calls the same code:

```go
counts, err := authexport.Export(ctx, store, out, authexport.Options{
	Recipients: recipients, TOTPKeys: keys, RPID: "app.example.com",
})

plan, err := authexport.ReadClerk(file, authexport.SourceOptions{AcceptBcrypt: true})
if err == nil {
	_, err = plan.Import(ctx, store)
}
```

`store` must implement `authexport.Store`, which `memstore`,
`sqlitestore`, and `pgstore` do.

## Format reference

An export file's name ends in `.jsonl.age`. Decrypted, it is UTF-8 JSON
Lines: one JSON object for each line, at most 1 MiB for each line.

- Binary values are base64url without padding.
- Times are RFC 3339 in UTC, with at most microseconds.
- Password hashes are PHC strings, or bcrypt strings that aren't
  upgraded yet.
- Passkey public keys are COSE keys.
- TOTP secrets are base32 without padding.

### Lines

| Line | `type` | Fields |
|---|---|---|
| First | `header` | `format` (`tensile-auth-export`), `version` (`1`), `created_at`, `library_version`, `store` (`postgres` or `sqlite`), `rp_id`, and `origins` |
| Middle | `user` | One user; see the next table |
| Middle | `agent` | `id`, `owner`, `name`, `scopes`, `created_at`, `disabled_at`, `claimed_type`, `type_verified`, and `claimed_at` |
| Last | `end` | `users`, `agents`, `emails`, `passwords`, `passkeys`, `totp`, `recovery_codes`, and `identities`: the count of each record |

### The user line

| Field | Contents |
|---|---|
| `id` | The user ID |
| `email` | `key` (the normalized address), `address`, `created_at`, and `verified_at`, which is left out for an unverified address |
| `password` | `hash`, `version`, and `changed_at`; or `invalidated: true` for a password an administrator invalidated |
| `passkeys` | `user_handle`, and `credentials`: for each, `id`, `name`, `public_key`, `aaguid`, `transports`, `sign_count`, `backup_eligible`, `backup_state`, `prf`, `created_at`, `last_used_at`, `clone_warned_at`, and `data` |
| `totp` | `secret`, `algorithm` (`SHA1`), `digits` (`6`), `period` (`30`), `last_step`, `created_at`, `confirmed_at`, and `disabled_at`, which is set for a locked factor |
| `recovery_codes` | The SHA-256 of each unused code, in lowercase hexadecimal, taken over the code as 24 uppercase Crockford base32 characters without dashes |
| `identities` | For each: `issuer`, `subject`, `created_at`, and `last_used_at`. Google's issuer is `https://accounts.google.com`, and GitHub's is `https://github.com` with the numeric user ID as the subject |

A field is left out when the user has no such record.

### Rules for readers

- Accept major version `1`, ignore unknown fields, and refuse an
  unknown `type`: an unknown record may hold credentials.
- Refuse a file without the `end` line, or with counts that differ from
  the lines read.
- `data` is the passkey credential as the `passkey` package stores it.
  Other products read the documented fields.
- `last_step` is the last TOTP time step used. Refuse a code at or
  before it.
- Unconfirmed TOTP factors and unclaimed agents aren't in the file.
- Sessions, tokens, the audit log, keys, and configuration aren't in
  the file.
