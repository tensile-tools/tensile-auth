# migrations

The server's own tables, apart from the library's: one numbered set for Postgres and one for SQLite. The server records them in `tensile_auth_server_schema_version`, next to the library's `tensile_auth_schema_version`.

Migrations only add. A migration that removes or rewrites data waits for a major version, so a rollback to the previous minor release keeps working.

## Contents

| Name | What it holds |
|---|---|
| [`postgres/`](postgres) | Migrations for Postgres |
| [`sqlite/`](sqlite) | Migrations for SQLite |
