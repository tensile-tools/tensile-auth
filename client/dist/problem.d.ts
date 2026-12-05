/** A factor the account can step up with. */
export type Method = 'passkey' | 'totp' | 'recovery' | 'federated' | 'external' | 'password' | 'bridged';
/** How strongly a person proved who they are. */
export type Assurance = 'none' | 'recovering' | 'single' | 'multi';
/** An approval an agent can wait for instead of stopping. */
export interface ChallengeApproval {
    id: string;
    url?: string;
    summary: string;
    expires_in: number;
    /** The Prefer header value to send with the retry, for example `wait=60`. */
    wait_hint?: string;
}
/** What would turn a refusal into a success. */
export interface Challenge {
    action: string;
    assurance: Assurance;
    within_seconds?: number;
    human?: boolean;
    scopes?: string[];
    satisfy_with: Method[];
    begin?: string;
    approval?: ChallengeApproval;
    purpose?: {
        name: string;
        resource?: string;
    };
}
/** One error shape for every refusal. */
export interface Problem {
    type: string;
    title: string;
    status: number;
    code: string;
    detail?: string;
    fix?: string;
    retry_after?: number;
    challenge?: Challenge;
}
/** The media type of problem responses. */
export declare const problemType = "application/problem+json";
/** Codes whose challenge a step-up can satisfy. */
export declare const stepUpCodes: Set<string>;
/**
 * Reads the problem from a failed response. A response that isn't a
 * problem becomes one with the code `http_<status>`, so callers handle a
 * single shape.
 */
export declare function readProblem(res: Response): Promise<Problem>;
/** An error that carries a problem, thrown by `AuthClient.fetch`. */
export declare class ProblemError extends Error {
    readonly problem: Problem;
    constructor(problem: Problem);
}
