# internal

Packages that the library's own packages share and that applications can't import. Go refuses an import of `internal/...` from outside this module.

## Contents

| Name | What it holds |
|---|---|
| [`emailcode/`](emailcode) | Single-use codes sent by email, for confirming an address or resetting a password |
| [`migrate/`](migrate) | Reads the numbered SQL migrations of the store packages |
| [`resourceuri/`](resourceuri) | Puts resource indicators (RFC 8707) in one canonical form |
| [`safefetch/`](safefetch) | Fetches small documents from URLs an attacker may choose, reaching only the public internet |
| [`seal/`](seal) | Encrypts small secrets at rest with AES-256-GCM, under a key ring that rotates |
| [`token/`](token) | Generates, parses, and hashes opaque bearer tokens |

## See also

- [Design and invariants](../docs/ARCHITECTURE.md)
