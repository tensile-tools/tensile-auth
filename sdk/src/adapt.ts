// What every adapter does with a request: read its credential, call
// /v1/check with the route's need and approval, and turn the answer into
// a principal or a response. Adapters only translate to their framework.

import { credentialOf, preferWait, requestInfo, TensileError, type Action, type Need, type Principal, type Tensile } from './core.ts'
import { problemResponse, unauthenticated, unavailable, type Problem } from './problem.ts'

/** The header an agent retries with after its human approves. */
export const approvalHeader = 'tensile-approval'

/** What a route asks of the check. */
export interface Gate {
  need?: Need
  /** Describes the exact action, so an agent can ask its human to approve it. */
  action?: Action
  clientIp?: string
  resource?: string
  /** Replaces the client's `approvalWait` for this route, in seconds from 0 to 60. */
  wait?: number
}

/** Options of an adapter's `approvable`. */
export interface ApprovableOptions {
  /**
   * The longest this route holds an agent's retry for the person's
   * decision, in seconds from 0 to 60 or a duration such as `'25s'`.
   * Defaults to the client's `approvalWait`. On serverless, keep the
   * route's `maxDuration` at least this plus 5 seconds.
   */
  wait?: number | string
}

/** The outcome for one request. Copy `setCookies` and `headers` onto the response in every case. */
export type Decision =
  | { kind: 'allowed'; principal: Principal; setCookies: string[]; headers: Record<string, string> }
  | { kind: 'anonymous'; setCookies: string[]; headers: Record<string, string> }
  | { kind: 'refused'; response: Response; problem: Problem }

/**
 * Decides one request. Without a need, a request with no credential, or
 * with a session cookie the server no longer knows, is anonymous, as in
 * `authhttp.Middleware`; with a need, it is refused. An outage or a bad
 * app key is refused with 503, never 401.
 *
 * With `gate.action`, the check creates or redeems an approval. It offers
 * the agent a wait of the route's `wait`, or the client's `approvalWait`,
 * and on a retry holds the check for the smallest of that and the
 * agent's own `Prefer: wait=N`; without that header it doesn't wait. The
 * check ends when `req.signal` aborts, as when the agent disconnects.
 */
export async function decide(auth: Tensile, req: Request, gate: Gate = {}): Promise<Decision> {
  const credential = credentialOf(req)
  if (!credential) {
    if (!gate.need) return { kind: 'anonymous', setCookies: [], headers: {} }
    return { kind: 'refused', problem: unauthenticated, response: problemResponse(unauthenticated) }
  }
  let r
  try {
    const approvalId = req.headers.get(approvalHeader) ?? undefined
    let approval
    if (gate.action) {
      const cap = gate.wait ?? auth.approvalWait
      const wait = approvalId ? Math.min(preferWait(req.headers.get('prefer')), cap) : cap
      approval = { ...(approvalId ? { id: approvalId } : {}), action: gate.action, ...(wait > 0 ? { wait } : {}) }
    }
    r = await auth.check({
      credential,
      request: requestInfo(req, gate.clientIp),
      need: gate.need,
      approval,
      resource: gate.resource,
      signal: req.signal,
    })
  } catch (err) {
    // The end user went away: nobody reads the answer.
    if (req.signal?.aborted) return { kind: 'refused', problem: unavailable, response: problemResponse(unavailable) }
    if (!(err instanceof TensileError)) throw err
    console.error(`tensile: answering 503: ${err.message}`)
    return { kind: 'refused', problem: unavailable, response: problemResponse(unavailable, { headers: { 'retry-after': '5' } }) }
  }
  if (r.allowed) return { kind: 'allowed', principal: r.principal, setCookies: r.set_cookies, headers: r.headers }
  if (!gate.need && credential.cookie && r.problem.code === 'unauthenticated') {
    return { kind: 'anonymous', setCookies: r.set_cookies, headers: r.headers }
  }
  const headers = new Headers(r.headers)
  for (const c of r.set_cookies) headers.append('set-cookie', c)
  return { kind: 'refused', problem: r.problem, response: problemResponse(r.problem, { headers }) }
}

/** Copies a decision's cookies and headers onto `headers`. */
export function applyTo(headers: Headers, d: Decision): void {
  if (d.kind === 'refused') return
  for (const [k, v] of Object.entries(d.headers)) headers.set(k, v)
  for (const c of d.setCookies) headers.append('set-cookie', c)
}
