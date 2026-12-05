// Package auth authenticates the humans who use an application and the AI
// agents acting for them.
//
// A human signs in with a passkey (package passkey), a recovery code
// (package recovery), TOTP as a second factor (package totp), or an
// external identity provider (package federation). Factors return proofs,
// and [Service.BeginSignIn] and [Service.CompleteSignIn] turn them into a
// session, asking for a second factor when the account needs one. From a
// session, the human delegates narrower, shorter-lived sessions to agents
// with [Service.Delegate], and agents delegate further to sub-agents.
// Every [Principal] names the responsible human, however deep the
// delegation goes.
//
// Operations declare what they need with a [Need]: a minimum [Assurance],
// how recent the human's proof must be, whether only a human may act, and
// scopes. [Service.Require] enforces it, records every refusal, and
// returns a [Refusal] that says how to satisfy it. [Describe] turns every
// error the library returns into one RFC 9457 [Problem]. An agent refused
// a human-only action can ask its human with [Service.RequestApproval],
// who approves that exact action with one passkey tap.
//
// Delegation only ever narrows: a child session gets a subset of its
// parent's scopes, never outlives its parent, and the chain is capped at
// [Policy.MaxDepth]. Revoking a session revokes everything delegated from
// it before [Service.Revoke] returns.
//
// Tokens are opaque, prefixed, and checksummed, for example "tss_…" for a
// human session and "tsa_…" for an agent session, so secret scanners can
// find leaked ones. Only their SHA-256 digest is stored, and the [Token]
// type redacts itself when printed, logged, or marshaled.
//
// Every change is recorded in an audit log in the same transaction as the
// change. Read it with [Service.Events].
//
// Storage is pluggable through [Store] and [FactorStore]: memstore for
// tests, sqlitestore, and pgstore, each checked by the storetest
// conformance suite. Package authhttp connects the service to net/http,
// and the browser client lives in client/. Start with docs/guide.md.
package auth
