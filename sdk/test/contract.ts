// Type-level checks of the SDK's types against src/gen/api.ts, which is
// generated from server/openapi.json. `npm run check` type-checks this
// file, so a field the SDK sends or reads that the document lacks fails
// the build. It has no runtime tests.

import type { Problem as ClientProblem } from '@tensile-tools/auth-client'

import type { Action, Agent, ApprovalCreated, CheckRequest, CheckRequestInfo, Delegated, Meta, Principal, Session, User, WireNeed } from '../src/api.ts'
import type { components } from '../src/gen/api.ts'

type G = components['schemas']

// SameKeys is true when A and B name exactly the same fields.
type SameKeys<A, B> = [Exclude<keyof A, keyof B>, Exclude<keyof B, keyof A>] extends [never, never] ? true : false
const ok = <T extends true>(t: T) => t

// What the SDK sends is valid for the document, field by field.
const sendsCheck = (b: CheckRequest): G['CheckRequest'] => b
const sendsNeed = (n: WireNeed): G['Need'] => n
const sendsAction = (a: Action): G['Action'] => a
ok<SameKeys<CheckRequest, G['CheckRequest']>>(true)
ok<SameKeys<CheckRequestInfo, G['CheckRequest']['request']>>(true)

// What the SDK reads is what the document answers, with no invented fields.
const readsPrincipal = (p: G['Principal']): Omit<Principal, 'assurance'> => p
const writesPrincipal = (p: Principal): G['Principal'] => p
ok<SameKeys<Principal, G['Principal']>>(true)
const readsMeta = (m: G['Meta']): Meta => m

// The routes that act for a person answer the document's shapes, unwrapped.
const readsUser = (u: G['User']): User => u
const readsAgent = (a: G['Agent']): Agent => a
const readsDelegated = (d: G['Delegated']): Delegated => d
const readsApproval = (a: G['ApprovalCreated']): ApprovalCreated => a
const writesSession = (s: Session): G['Session'] => s
ok<SameKeys<User, G['User']>>(true)
ok<SameKeys<Agent, G['Agent']>>(true)
ok<SameKeys<Delegated, G['Delegated']>>(true)
ok<SameKeys<ApprovalCreated, G['ApprovalCreated']>>(true)
ok<SameKeys<Session, G['Session']>>(true)

// The browser client's Problem must stay assignable to and from the
// document's, with its challenge, as docs/design/server.md requires.
const problemToClient = (p: G['Problem']): ClientProblem => p
const problemFromClient = (p: ClientProblem): G['Problem'] => p
ok<SameKeys<ClientProblem, G['Problem']>>(true)
ok<SameKeys<NonNullable<ClientProblem['challenge']>, G['Challenge']>>(true)

void [readsUser, readsAgent, readsDelegated, readsApproval, writesSession, sendsCheck, sendsNeed, sendsAction, readsPrincipal, writesPrincipal, readsMeta, problemToClient, problemFromClient]
