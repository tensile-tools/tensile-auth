// @tensile-tools/auth: the backend SDK of the tensile-auth server.

export {
  apiVersion, compareVersions, createTensile, credentialOf, encodeSubject, maxApprovalWait, onServerless, preferWait, readCookie, requestInfo,
  sdkVersion, seconds, serverURL, sessionCookie, signedOut, TensileError, waitSeconds, wireNeed,
  type Action, type Agent, type ApprovalCreated, type CheckInput, type CheckRequestInfo, type CheckResult, type Credential, type Meta,
  type Need, type Principal, type Session, type Subject, type Tensile, type TensileErrorKind, type TensileOptions, type User, type Delegated,
  type WireNeed,
} from './core.ts'
export {
  problem, ProblemError, problemResponse, problemType, readProblem, stepUpCodes, unauthenticated, unavailable, wwwAuthenticate,
  type Assurance, type Challenge, type ChallengeApproval, type Method, type Problem,
} from './problem.ts'
export { clientIpReader, ipOrUndefined, type ClientIpOptions, type Peer, type TrustProxy } from './clientip.ts'
export { BodyTooLargeError, maxBody, readBytes, readJSON, readText } from './body.ts'
export {
  createProxy, filterCookieHeader, isLibrarySetCookie, isProxied, libraryCookies, maxRequestBody, proxyPrefixes,
  type ProxyContext, type ProxyHandler, type ProxyOptions, type ProxyRoutes,
} from './proxy.ts'
export { answerHook, signWebhook, verifyWebhook, WebhookError, type HookAnswer, type HookAnswerOptions, type WebhookEvent, type WebhookOptions } from './webhooks.ts'
export type { components, operations, paths } from './gen/api.ts'
export type { CheckRequest, SessionTree } from './api.ts'
export { maxCacheTtlMs, type CacheOptions, type CacheState } from './cache.ts'
