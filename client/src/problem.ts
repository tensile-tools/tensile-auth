// Problem details (RFC 9457) as tensile-auth writes them.

/** A factor the account can step up with. */
export type Method = 'passkey' | 'totp' | 'recovery' | 'federated' | 'external' | 'password' | 'bridged'

/** How strongly a person proved who they are. */
export type Assurance = 'none' | 'recovering' | 'single' | 'multi'

/** An approval an agent can wait for instead of stopping. */
export interface ChallengeApproval {
  id: string
  url?: string
  summary: string
  expires_in: number
  /** The Prefer header value to send with the retry, for example `wait=60`. */
  wait_hint?: string
}

/** What would turn a refusal into a success. */
export interface Challenge {
  action: string
  assurance: Assurance
  within_seconds?: number
  human?: boolean
  scopes?: string[]
  satisfy_with: Method[]
  begin?: string
  approval?: ChallengeApproval
  purpose?: { name: string; resource?: string }
}

/** One error shape for every refusal. */
export interface Problem {
  type: string
  title: string
  status: number
  code: string
  detail?: string
  fix?: string
  retry_after?: number
  challenge?: Challenge
}

/** The media type of problem responses. */
export const problemType = 'application/problem+json'

/** Codes whose challenge a step-up can satisfy. */
export const stepUpCodes = new Set(['step_up_required', 'stronger_factor_required'])

/**
 * Reads the problem from a failed response. A response that isn't a
 * problem becomes one with the code `http_<status>`, so callers handle a
 * single shape.
 */
export async function readProblem(res: Response): Promise<Problem> {
  const type = res.headers.get('content-type') ?? ''
  if (type.startsWith(problemType) || type.startsWith('application/json')) {
    try {
      const body = (await res.json()) as Partial<Problem>
      if (typeof body.code === 'string' && typeof body.title === 'string') {
        return { ...body, status: body.status ?? res.status } as Problem
      }
    } catch {
      // Fall through to the generic problem.
    }
  }
  return {
    type: 'about:blank',
    title: res.statusText || 'Request failed',
    status: res.status,
    code: `http_${res.status}`,
    fix: 'Try again.',
  }
}

/** An error that carries a problem, thrown by `AuthClient.fetch`. */
export class ProblemError extends Error {
  readonly problem: Problem
  constructor(problem: Problem) {
    super(problem.fix ? `${problem.title}. ${problem.fix}` : problem.title)
    this.name = 'ProblemError'
    this.problem = problem
  }
}
