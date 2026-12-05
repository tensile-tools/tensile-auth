# Tamper-evident audit log

This design makes the audit log tamper-evident: changing, deleting, or reordering a recorded event is detectable. It addresses abuse by an insider or an administrator, and supports OWASP ASVS 5.0 requirement 16.4.2.

## Goals and limits

- **Detect** edits, deletions, reordering, and truncation of sealed events, including by someone with write access to the database.
- **Never slow audited writes.** Events are written in the same transaction as each change, and that path stays as it is.
- **Not a goal:** preventing tampering, or detecting tampering with an event before it is sealed. Run the sealer often to keep that window short.

## Design

1. **Seal after commit.** `Service.SealAudit` reads committed events that have no position yet, in `Seq` order, and gives each the next position (`Pos`) and a hash: SHA-256 over a version tag, the previous event's hash, the position, and every stored field of the event, in a fixed, length-prefixed encoding. `Store.SealEvents` runs this in one transaction, serialized against other sealers: a Postgres advisory lock per schema, or SQLite's `BEGIN IMMEDIATE`. Several servers can run the sealer at once.
2. **Chain order is seal order.** On Postgres, transactions can commit out of `Seq` order. A late commit is sealed in a later batch, after events with a larger `Seq`. Sealing at insert time would avoid that, but every audited write would then wait on one lock.
3. **Verify.** `Service.VerifyAudit` walks the chain in position order, recomputes every hash, and returns `ErrAuditTampered` with the first bad position. It doesn't seal first: an unsealed event may already have been changed, and sealing it during a verify would put it in the chain as if it were checked. `Service.UnsealedAudit` reports how many events aren't sealed and when the oldest was recorded, so a caller can see what a verify didn't cover.
4. **Sign checkpoints.** Someone who can write to the database could rebuild the whole chain. `Service.Checkpoint` signs the chain head (position, hash, and time) with an Ed25519 key that the application holds. Store checkpoints where the database's administrators can't change them, for example a git ref, object storage with retention, or another system's log. Pass the latest one to `VerifyAudit`, and to `Checkpoint`, which checks its signature and verifies the chain against it before signing, so it never signs a rebuilt chain.
5. **Run.** `Service.Run` seals once per window (1 minute by default) and when it stops. The application must run it, on every server, for as long as the service runs. If nothing runs it, nothing is sealed, and `VerifyAudit` covers none of the events recorded since.

## What it can't detect

- Tampering with an event before it is sealed. `UnsealedAudit` shows how many events are in that state.
- A rebuilt chain, if no checkpoint is kept outside the attacker's reach.
- Events appended after the last checkpoint by someone with database access. They are part of a valid chain until a later checkpoint.

## Algorithms

| Use | Algorithm | Key |
|---|---|---|
| Chain hash | SHA-256 (standard library) | None |
| Checkpoint signature | Ed25519 (`crypto/ed25519`) | The application's key |
