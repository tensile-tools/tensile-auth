// Problem details (RFC 9457): the browser client's types, re-exported,
// and the helpers a backend needs to answer with them.

import type { Problem } from '@tensile-tools/auth-client'

import { readJSON } from './body.ts'

export type { Assurance, Challenge, ChallengeApproval, Method, Problem } from '@tensile-tools/auth-client'

/** The media type of problem responses. */
export const problemType = 'application/problem+json'

/** Codes whose challenge a step-up can satisfy. */
export const stepUpCodes: ReadonlySet<string> = new Set(['step_up_required', 'stronger_factor_required'])

/** Builds a problem with the `urn:tensile:auth:problem:` type for `code`. */
export function problem(status: number, code: string, title: string, fix?: string): Problem {
  return { type: `urn:tensile:auth:problem:${code}`, title, status, code, ...(fix ? { fix } : {}) }
}

/** The problem every missing or rejected credential gets. */
export const unauthenticated: Problem = problem(401, 'unauthenticated', 'Sign in to continue', 'Sign in again.')

/** The problem an adapter answers when the server can't decide. Never a 401. */
export const unavailable: Problem = problem(503, 'unavailable', 'Try again shortly', 'Try again in a few seconds.')

/**
 * Turns a problem into a response. A step-up challenge gets the RFC 9470
 * `WWW-Authenticate` header, and a throttle gets `Retry-After`.
 */
export function problemResponse(p: Problem, init: { headers?: HeadersInit } = {}): Response {
  const headers = new Headers(init.headers)
  headers.set('content-type', problemType)
  headers.set('cache-control', 'no-store')
  headers.set('x-content-type-options', 'nosniff')
  const www = wwwAuthenticate(p)
  if (www && !headers.has('www-authenticate')) headers.set('www-authenticate', www)
  if (p.retry_after && !headers.has('retry-after')) headers.set('retry-after', String(p.retry_after))
  return new Response(JSON.stringify(p), { status: p.status, headers })
}

/**
 * The `WWW-Authenticate` header for a problem, as `authhttp.WriteProblem`
 * writes it: an RFC 9470 `insufficient_user_authentication` challenge for
 * a step-up, plain `Bearer` for a 401, and nothing otherwise.
 */
export function wwwAuthenticate(p: Problem): string | undefined {
  if (stepUpCodes.has(p.code)) {
    let v = `Bearer error="insufficient_user_authentication", error_description="${p.title.replace(/["\\]/g, '')}"`
    if (p.challenge?.within_seconds) v += `, max_age=${p.challenge.within_seconds}`
    return v
  }
  if (p.status === 401) return 'Bearer'
  return undefined
}

/** An error that carries a problem: a refusal of a call made for a person, or a refusal thrown by `require`. */
export class ProblemError extends Error {
  readonly problem: Problem
  /** Headers and cookies to send with the problem, for example a cleared cookie. */
  readonly headers: Headers
  constructor(problem: Problem, headers?: HeadersInit) {
    super(problem.fix ? `${problem.title}. ${problem.fix}` : problem.title)
    this.name = 'ProblemError'
    this.problem = problem
    this.headers = new Headers(headers)
  }

  /** The problem as a response, with its headers. */
  toResponse(): Response {
    return problemResponse(this.problem, { headers: this.headers })
  }
}

/** Reads a problem from a failed response, or makes one with the code `http_<status>`. */
export async function readProblem(res: Response): Promise<Problem> {
  const type = res.headers.get('content-type') ?? ''
  if (type.startsWith(problemType) || type.startsWith('application/json')) {
    try {
      const body = await readJSON<Partial<Problem>>(res)
      if (typeof body.code === 'string' && typeof body.title === 'string') {
        return { ...body, status: body.status ?? res.status } as Problem
      }
    } catch {
      // Fall through to the generic problem.
    }
  }
  return problem(res.status, `http_${res.status}`, res.statusText || 'Request failed', 'Try again.')
}
