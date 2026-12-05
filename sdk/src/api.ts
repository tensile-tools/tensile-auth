// The SDK's types of the server's app API (/v1/).
//
// gen/api.ts is generated from server/openapi.json with `npm run gen`.
// Its types are looser than what the server sends: `assurance` is any
// string. This file narrows them for the SDK's callers, and
// test/contract.ts fails when a type here names a field the document
// doesn't have.

import type { components } from './gen/api.ts'
import type { Assurance, Problem } from './problem.ts'

type G = components['schemas']

/**
 * Exactly one credential: the `__Host-session` cookie's value, or the
 * request's `Authorization` header, with the `DPoP` header when the scheme
 * is DPoP.
 */
export type Credential =
  | { cookie: string; authorization?: never; dpop?: never }
  | { authorization: string; dpop?: string; cookie?: never }

/** The request the app received, as the end user sent it. */
export type CheckRequestInfo = G['CheckRequest']['request']

/** A need in its wire form. */
export type WireNeed = G['Need']

/** One exact operation an agent asks its human to approve. */
export type Action = G['Action']

/** The body of `POST /v1/check`. */
export type CheckRequest = Omit<G['CheckRequest'], 'credential'> & { credential: Credential }

/** The authenticated caller of a request. */
export type Principal = Omit<G['Principal'], 'assurance'> & { assurance: Assurance }

/** The answer of `POST /v1/check`: the end user's outcome, with the cookies and headers to send them. */
export type CheckResult =
  | { allowed: true; principal: Principal; set_cookies: string[]; headers: Record<string, string> }
  | { allowed: false; problem: Problem; set_cookies: string[]; headers: Record<string, string> }

/** The server's version, the API versions it serves, and its preset. */
export type Meta = G['Meta']

/** The summary of one user. `email` is `null` when the user has no address. */
export type User = G['User']

/** An agent a person owns, as `POST /v1/agents` returns it. */
export type Agent = G['Agent']

/** The answer of `POST /v1/agents/{id}/delegate`: the agent's token, `tsa_…`, shown once. */
export type Delegated = G['Delegated']

/** The answer of `POST /v1/approvals`. */
export type ApprovalCreated = G['ApprovalCreated']

/** One live session, with the sessions delegated from it in `children`. */
export type Session = Omit<G['Session'], 'kind' | 'children'> & { kind: Principal['kind']; children: Session[] }

/** The answer of `GET /v1/sessions/tree`. */
export type SessionTree = { sessions: Session[] }
