// @tensile-tools/auth-client: the browser side of tensile-auth.

export {
  AuthClient, createAuthClient, defaultEndpoints, deriveKey,
  type Activity, type ActivityEvent, type AgentRef, type ApprovalView, type ClientOptions, type RecoverySignInView, type SessionView, type EnterOptions, type Endpoints, type Outcome, type PasswordStatus, type SessionEvent, type StepUpOptions, type TOTPStatus,
} from './client.ts'
export {
  ProblemError, problemType, readProblem, stepUpCodes,
  type Assurance, type Challenge, type ChallengeApproval, type Method, type Problem,
} from './problem.ts'
export { capabilities, fromBase64url, toBase64url, type Capabilities } from './webauthn.ts'
export { mountDevTools, type DevToolsOptions } from './devtools.ts'
