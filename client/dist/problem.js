// Problem details (RFC 9457) as tensile-auth writes them.
/** The media type of problem responses. */
export const problemType = 'application/problem+json';
/** Codes whose challenge a step-up can satisfy. */
export const stepUpCodes = new Set(['step_up_required', 'stronger_factor_required']);
/**
 * Reads the problem from a failed response. A response that isn't a
 * problem becomes one with the code `http_<status>`, so callers handle a
 * single shape.
 */
export async function readProblem(res) {
    const type = res.headers.get('content-type') ?? '';
    if (type.startsWith(problemType) || type.startsWith('application/json')) {
        try {
            const body = (await res.json());
            if (typeof body.code === 'string' && typeof body.title === 'string') {
                return { ...body, status: body.status ?? res.status };
            }
        }
        catch {
            // Fall through to the generic problem.
        }
    }
    return {
        type: 'about:blank',
        title: res.statusText || 'Request failed',
        status: res.status,
        code: `http_${res.status}`,
        fix: 'Try again.',
    };
}
/** An error that carries a problem, thrown by `AuthClient.fetch`. */
export class ProblemError extends Error {
    problem;
    constructor(problem) {
        super(problem.fix ? `${problem.title}. ${problem.fix}` : problem.title);
        this.name = 'ProblemError';
        this.problem = problem;
    }
}
