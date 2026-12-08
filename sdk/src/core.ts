// The core client: createTensile, check, calls on a person's behalf,
// the meta check, and transport safety.

import type {
  Action, Agent, ApprovalCreated, CheckRequest, CheckRequestInfo, CheckResult, Credential,
  Delegated, Meta, Principal, Session, SessionTree, User, WireNeed,
} from './api.ts'
import { problem, ProblemError, readProblem, unauthenticated, type Assurance, type Problem } from './problem.ts'
import { BodyTooLargeError, readJSON } from './body.ts'
import { cacheKey, CheckCache, watchEvents, type CacheOptions, type CacheState } from './cache.ts'
import { createProxy, type ProxyHandler, type ProxyRoutes } from './proxy.ts'
import { serverURL } from './transport.ts'
import { answerHook, verifyWebhook, type HookAnswer, type WebhookEvent, type WebhookOptions } from './webhooks.ts'

export type { Action, Agent, ApprovalCreated, CheckRequestInfo, CheckResult, Credential, Delegated, Meta, Principal, Session, User, WireNeed }

/** The SDK's version, sent as `Tensile-Auth-SDK`. It is the version of the Go module, the image, and the browser client. */
export const sdkVersion = '0.5.1'

/** The API version the SDK was written against. */
export const apiVersion = 'v1'

/** The name of the session cookie. */
export const sessionCookie = '__Host-session'

/**
 * What an operation requires of its caller. `within` is seconds, or a
 * duration such as `'10m'` or `'1h30m'`.
 */
export interface Need {
  action: string
  human?: boolean
  assurance?: Assurance
  within?: number | string
  scopes?: string[]
  /**
   * How long an approval for this need lives, from 1 minute to 24 hours:
   * seconds, or a duration such as `'2h'`. Defaults to 5 minutes. Set it
   * for agents that run in the background.
   */
  approvalTtl?: number | string
}

/** The input of `check`. */
export interface CheckInput {
  credential: Credential
  request: CheckRequestInfo
  need?: Need
  /**
   * An approval to redeem (`id` set), or the action to create one for.
   * `wait` is seconds, 0 to 60, sent as `Prefer: wait=N`: on a redeem,
   * how long the server holds the check for the person's decision, and
   * on a create, the longest wait the refusal offers the agent. Without
   * it the server doesn't wait, and the refusal tells the agent to retry
   * after `Retry-After`. A waiting check's timeout is `wait` seconds
   * plus `timeoutMs`.
   */
  approval?: { id?: string; action: Action; wait?: number }
  /** The canonical URI of the resource this app serves, for tokens bound to a resource. */
  resource?: string
  /** Aborts the check, for example when the end user disconnects. `check` then rejects with the signal's reason. */
  signal?: AbortSignal
}

/** Options of `createTensile`. */
export interface TensileOptions {
  /** The server's URL, for example `http://tensile-auth:8080`. `http://` works only for loopback, private, and single-label hosts. */
  url: string
  /** The app key, `tsx_…`. Create one with `tensile-auth-server app-key create NAME`. */
  appKey: string
  /** How long each call may take, in milliseconds. Defaults to 5,000. */
  timeoutMs?: number
  /** Runs the first time this process sees a user ID, before the request continues. */
  onFirstSeen?: (principal: Principal) => void | Promise<void>
  /** The secret, or secrets while one rotates, that sign webhooks and hooks: `whsec_…`. */
  webhookSecret?: string | string[]
  /** Replaces `fetch`, for tests. */
  fetch?: typeof globalThis.fetch
  /** Receives warnings, such as a server older than the SDK. Defaults to `console.warn`. */
  warn?: (message: string) => void
  /**
   * The longest an approvable route holds an agent's retry for its
   * person's decision: seconds from 0 to 60, or a duration such as
   * `'25s'`. The agent asks with `Prefer: wait=N`; the wait is the
   * smallest of N, this, and the approval's remaining life, and the
   * refusal offers no more than this. 0 turns waiting off, and the agent
   * retries after `Retry-After` instead.
   *
   * Defaults to 50 on a long-running server, under the common 60-second
   * proxy idle timeout, and to 0 on a detected serverless platform
   * (`VERCEL`, `AWS_LAMBDA_FUNCTION_NAME`, `NETLIFY`, or an edge
   * runtime), where a function stopped mid-wait can spend the approval
   * without running the route. On serverless, set it with the function's
   * limit: `maxDuration >= approvalWait + 5`.
   */
  approvalWait?: number | string
  /**
   * Caches allowed `check` answers for up to 30 seconds while the server's
   * event stream is connected, and clears them on every change it reports.
   * Off by default. Turn it on only in a long-running process: it holds a
   * connection to the server. Call `close()` to stop it.
   */
  cache?: boolean | CacheOptions
}

/** Why a call failed without a decision. Adapters answer every one of them with 503, never 401. */
export type TensileErrorKind = 'outage' | 'app_key' | 'throttled' | 'bad_request' | 'no_v1'

/** A call that the server couldn't decide: an outage, a bad or throttled app key, or a malformed call. */
export class TensileError extends Error {
  readonly kind: TensileErrorKind
  readonly status?: number
  readonly problem?: Problem
  readonly retryAfter?: number
  constructor(kind: TensileErrorKind, message: string, o: { status?: number; problem?: Problem; retryAfter?: number; cause?: unknown } = {}) {
    super(message, { cause: o.cause })
    this.name = 'TensileError'
    this.kind = kind
    this.status = o.status
    this.problem = o.problem
    this.retryAfter = o.retryAfter
  }
}

/** Calls that act for a person, from `as(subject)`. */
export interface Subject {
  agents: {
    /** Creates an agent owned by the subject. */
    create(spec: { name: string; scopes: string[] }): Promise<Agent>
    /** Delegates a token for agent `id` from the subject's session. The token is shown once. */
    delegate(id: string, spec: { scopes: string[]; name?: string; ttl?: number | string; keyThumbprint?: string }): Promise<Delegated>
  }
  approvals: {
    /** Asks the subject's human to approve `action`. The subject is an agent. */
    request(spec: { action: Action; need: Need }): Promise<ApprovalCreated>
  }
  sessions: {
    /** The live sessions of the subject's user, as a tree. */
    tree(): Promise<Session[]>
  }
}

/** A client of one tensile-auth server. */
export interface Tensile {
  readonly options: Readonly<TensileOptions>
  /** The `approvalWait` in effect, in seconds: the option, or its default for this platform. */
  readonly approvalWait: number
  /** The cache's state, when `cache` is on. */
  readonly cache?: CacheState
  /** Stops the cache's event stream. A client without a cache has nothing to stop. */
  close(): void
  /**
   * Authenticates a credential, applies a need, and redeems an approval.
   * A refusal is data: it returns `{allowed: false, problem}` and throws
   * only a `TensileError`, for an outage or a bad app key.
   */
  check(input: CheckInput): Promise<CheckResult>
  /** The server's version, API versions, and preset. */
  meta(): Promise<Meta>
  users: {
    /** The summary of a user, or `undefined` when the server doesn't know the ID. */
    get(id: string): Promise<User | undefined>
  }
  /** Calls on a person's behalf: `subject` is their credential, or a request that carries it. */
  as(subject: Credential | Request): Subject
  /** The proxy for the browser routes, as a Fetch API handler. `/auth/` is always on; turn the other groups on in `routes`. */
  proxy(routes?: ProxyRoutes & { timeoutMs?: number; claimTimeoutMs?: number }): ProxyHandler
  webhooks: {
    /** Checks a webhook's or hook's Standard Webhooks signature and returns its event. Throws `WebhookError`. */
    verify(request: Request, options?: Omit<WebhookOptions, 'secret'>): Promise<WebhookEvent>
    /** Answers a hook such as `sign_up`, signed for its `webhook-id` with `webhookSecret`, as the server requires. */
    answer(event: WebhookEvent, answer: HookAnswer): Promise<Response>
  }
}

/** Creates a client of the server at `options.url`. */
export function createTensile(options: TensileOptions): Tensile {
  const base = serverURL(options.url)
  if (!options.appKey) throw new TypeError('tensile: appKey is required')
  const fetchFn = options.fetch ?? globalThis.fetch.bind(globalThis)
  const timeoutMs = options.timeoutMs ?? 5000
  const warn = options.warn ?? ((m: string) => console.warn(m))
  const approvalWait = options.approvalWait === undefined ? (onServerless() ? 0 : 50) : waitSeconds(options.approvalWait, 'approvalWait')
  const seen = new Map<string, Promise<void>>()
  let metaChecked = false

  async function send(method: string, path: string, init: { body?: unknown; headers?: Record<string, string>; timeoutMs?: number; signal?: AbortSignal } = {}): Promise<Response> {
    if (!metaChecked) {
      metaChecked = true
      if (path !== '/v1/meta') void checkMeta()
    }
    const headers: Record<string, string> = {
      'tensile-app-key': options.appKey,
      'tensile-auth-sdk': sdkVersion,
      accept: 'application/json',
      ...init.headers,
    }
    if (init.body !== undefined) headers['content-type'] = 'application/json'
    const timeout = AbortSignal.timeout(init.timeoutMs ?? timeoutMs)
    try {
      return await fetchFn(new URL(path, base), {
        method,
        headers,
        body: init.body === undefined ? undefined : JSON.stringify(init.body),
        redirect: 'manual',
        signal: init.signal ? AbortSignal.any([timeout, init.signal]) : timeout,
      })
    } catch (err) {
      if (init.signal?.aborted) throw init.signal.reason
      throw new TensileError('outage', `tensile: ${method} ${path} failed: ${(err as Error).message}`, { cause: err })
    }
  }

  // failure turns a response that isn't a decision into a TensileError.
  async function failure(res: Response, path: string): Promise<TensileError> {
    const p = await readProblem(res)
    const msg = `tensile: ${path} answered ${res.status} ${p.code}`
    switch (res.status) {
      case 401: return new TensileError('app_key', `${msg}: check the app key`, { status: 401, problem: p })
      case 429: return new TensileError('throttled', msg, { status: 429, problem: p, retryAfter: Number(res.headers.get('retry-after')) || p.retry_after })
      case 404: return new TensileError('no_v1', `${msg}: the server doesn't serve ${apiVersion}`, { status: 404, problem: p })
      case 400: return new TensileError('bad_request', msg, { status: 400, problem: p })
      default: return new TensileError('outage', msg, { status: res.status, problem: p })
    }
  }

  // answer reads a server answer, at most 1 MiB of it; a larger or broken
  // answer is an outage, never a decision.
  async function answer<T>(res: Response, path: string): Promise<T> {
    try {
      return await readJSON<T>(res)
    } catch (err) {
      const why = err instanceof BodyTooLargeError ? 'an answer larger than 1 MiB' : 'an answer that is not JSON'
      throw new TensileError('outage', `tensile: ${path} sent ${why}`, { status: res.status, cause: err })
    }
  }

  async function checkMeta(): Promise<void> {
    try {
      const m = await meta()
      if (!m.api_versions.includes(apiVersion)) warn(`tensile: the server doesn't serve ${apiVersion}; it serves ${m.api_versions.join(', ')}`)
      else if (compareVersions(m.version, sdkVersion) < 0) warn(`tensile: the server is ${m.version}, older than the SDK's ${sdkVersion}; upgrade the server`)
    } catch (err) {
      if (err instanceof TensileError && err.kind === 'no_v1') warn(err.message)
      // Other failures surface on the calls themselves.
    }
  }

  async function meta(): Promise<Meta> {
    const res = await send('GET', '/v1/meta')
    if (res.status !== 200) throw await failure(res, '/v1/meta')
    return answer<Meta>(res, '/v1/meta')
  }

  async function firstSeen(p: Principal): Promise<void> {
    if (!options.onFirstSeen || !p.user) return
    let run = seen.get(p.user)
    if (!run) {
      if (seen.size >= 100_000) seen.clear()
      run = Promise.resolve().then(() => options.onFirstSeen!(p))
      seen.set(p.user, run)
      run.catch(() => seen.delete(p.user))
    }
    await run
  }

  const cache = options.cache ? new CheckCache(options.cache === true ? {} : options.cache) : undefined
  const stopWatching = cache
    ? watchEvents({
        url: new URL('/v1/events/stream', base), fetch: fetchFn, cache, warn,
        headers: { 'tensile-app-key': options.appKey, 'tensile-auth-sdk': sdkVersion },
      })
    : () => {}

  async function check(input: CheckInput): Promise<CheckResult> {
    const credential = onlyCredential(input.credential)
    const body: CheckRequest = { credential, request: input.request }
    if (input.need) body.need = wireNeed(input.need)
    let wait = 0
    if (input.approval) {
      const { id, action } = input.approval
      body.approval = id ? { id, action } : { action }
      wait = clampWait(input.approval.wait)
    }
    if (input.resource) body.resource = input.resource
    const generation = cache?.generation ?? 0
    const key = cache?.active ? await cacheKey(body) : undefined
    const hit = key ? cache!.get(key) : undefined
    if (hit) {
      await firstSeen(hit.principal)
      return hit
    }
    // A waiting redeem may take the whole wait before the server answers.
    const held = body.approval?.id ? wait * 1000 : 0
    let out: CheckResult
    try {
      const res = await send('POST', '/v1/check', {
        body, signal: input.signal, timeoutMs: timeoutMs + held, ...(wait > 0 ? { headers: { prefer: `wait=${wait}` } } : {}),
      })
      if (res.status !== 200) throw await failure(res, '/v1/check')
      out = await answer<CheckResult>(res, '/v1/check')
    } catch (err) {
      if (input.signal?.aborted) throw input.signal.reason
      throw err
    }
    out.set_cookies ??= []
    out.headers ??= {}
    if (key) cache!.set(key, out, generation)
    if (out.allowed) await firstSeen(out.principal)
    return out
  }

  // personal runs a call for a subject: a refusal throws ProblemError,
  // and a failure to decide throws TensileError.
  async function personal<T>(method: string, path: string, subject: Credential, body?: Record<string, unknown>): Promise<T> {
    const res = body === undefined
      ? await send(method, path, { headers: { 'tensile-subject': encodeSubject(subject) } })
      : await send(method, path, { body: { subject, ...body } })
    if (res.ok) return answer<T>(res, path)
    // A bare 404 means the server doesn't serve the route at all.
    if (res.status === 404 && !isProblem(res)) throw await failure(res, path)
    if (res.status === 401 || res.status === 403 || res.status === 404 || res.status === 409 || res.status === 422) {
      const p = await readProblem(res)
      // A bad app key answers app_key_invalid; any other 401 is about the
      // subject's credential.
      if (res.status === 401 && p.code === 'app_key_invalid') throw new TensileError('app_key', `tensile: ${path}: check the app key`, { status: 401, problem: p })
      throw new ProblemError(p)
    }
    if (res.status === 400) throw new ProblemError(await readProblem(res))
    throw await failure(res, path)
  }

  return {
    options: Object.freeze({ ...options }),
    approvalWait,
    ...(cache ? { cache } : {}),
    close: stopWatching,
    check,
    meta,
    users: {
      async get(id) {
        const path = `/v1/users/${encodeURIComponent(id)}`
        const res = await send('GET', path)
        // A problem means the server doesn't know the user; a bare 404
        // means it doesn't serve the API at all.
        if (res.status === 404 && isProblem(res)) return undefined
        if (res.status !== 200) throw await failure(res, path)
        return answer<User>(res, path)
      },
    },
    as(subject) {
      const credential = subject instanceof Request ? credentialOf(subject) : onlyCredential(subject)
      if (!credential) throw new ProblemError(unauthenticated)
      return {
        agents: {
          create: spec => personal<Agent>('POST', '/v1/agents', credential, { name: spec.name, scopes: spec.scopes }),
          delegate: (id, spec) => personal<Delegated>('POST', `/v1/agents/${encodeURIComponent(id)}/delegate`, credential, {
            scopes: spec.scopes,
            ...(spec.name ? { name: spec.name } : {}),
            ...(spec.ttl !== undefined ? { ttl_seconds: seconds(spec.ttl) } : {}),
            ...(spec.keyThumbprint ? { key_thumbprint: spec.keyThumbprint } : {}),
          }),
        },
        approvals: {
          request: spec => personal<ApprovalCreated>('POST', '/v1/approvals', credential, { action: spec.action, need: wireNeed(spec.need) }),
        },
        sessions: {
          tree: async () => (await personal<SessionTree>('GET', '/v1/sessions/tree', credential)).sessions,
        },
      }
    },
    proxy: (routes = {}) => createProxy({ ...routes, url: options.url, appKey: options.appKey, fetch: options.fetch }),
    webhooks: {
      verify(request, o = {}) {
        if (!options.webhookSecret) throw new TypeError('tensile: set webhookSecret to verify webhooks')
        return verifyWebhook(request, { ...o, secret: options.webhookSecret })
      },
      answer(event, answer) {
        if (!options.webhookSecret) throw new TypeError('tensile: set webhookSecret to answer hooks')
        return answerHook(event, answer, { secret: options.webhookSecret })
      },
    },
  }
}

/** Turns a need into its wire form: `within` becomes `within_seconds`. */
export function wireNeed(n: Need): WireNeed {
  if (!n.action) throw new TypeError('tensile: a need has an action')
  const w: WireNeed = { action: n.action }
  if (n.human) w.human = true
  if (n.assurance) w.assurance = n.assurance
  if (n.within !== undefined) w.within_seconds = seconds(n.within)
  if (n.scopes?.length) w.scopes = [...n.scopes]
  if (n.approvalTtl !== undefined) {
    const ttl = seconds(n.approvalTtl)
    if (ttl < 60 || ttl > 86_400) throw new RangeError(`tensile: approvalTtl must be 1 minute to 24 hours, not ${ttl} seconds`)
    w.approval_ttl_seconds = ttl
  }
  return w
}

/** Parses seconds, or a duration such as `'90s'`, `'10m'`, or `'1h30m'`, into whole seconds. */
export function seconds(d: number | string): number {
  if (typeof d === 'number') {
    if (!Number.isFinite(d) || d <= 0) throw new RangeError(`tensile: duration ${d} must be positive`)
    return Math.ceil(d)
  }
  const m = /^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/.exec(d.trim())
  if (!m || d.trim() === '') throw new RangeError(`tensile: duration ${JSON.stringify(d)} isn't like '10m' or '1h30m'`)
  const s = Number(m[1] ?? 0) * 3600 + Number(m[2] ?? 0) * 60 + Number(m[3] ?? 0)
  if (s <= 0) throw new RangeError(`tensile: duration ${JSON.stringify(d)} must be positive`)
  return s
}

/** The most seconds the server holds a check for an approval. */
export const maxApprovalWait = 60

/**
 * Parses an approval wait: seconds from 0 to 60, or a duration such as
 * `'25s'`. Throws a `RangeError` for anything else, naming `what`.
 */
export function waitSeconds(d: number | string, what = 'wait'): number {
  const s = typeof d === 'number' ? d : /^\s*0+s?\s*$/.test(d) ? 0 : seconds(d)
  if (!Number.isFinite(s) || s < 0 || s > maxApprovalWait) throw new RangeError(`tensile: ${what} must be 0 to ${maxApprovalWait} seconds, not ${JSON.stringify(d)}`)
  return Math.ceil(s)
}

/**
 * Returns the wait that a `Prefer` header asks for, as `wait=<seconds>`
 * (RFC 7240), at most 60 seconds, or 0 when it asks for none or the value
 * isn't a positive whole number. Only the first wait preference counts,
 * as in `authhttp`.
 */
export function preferWait(header: string | null | undefined): number {
  if (!header) return 0
  for (const part of header.split(',')) {
    const pref = part.split(';')[0]
    const i = pref.indexOf('=')
    if (i < 0 || pref.slice(0, i).trim().toLowerCase() !== 'wait') continue
    const v = pref.slice(i + 1).trim().replace(/^"|"$/g, '')
    if (!/^\+?\d+$/.test(v)) return 0
    const n = Number(v)
    return n > 0 ? Math.min(n, maxApprovalWait) : 0
  }
  return 0
}

/** Whether the process runs on a serverless platform, where `approvalWait` defaults to 0. */
export function onServerless(env: Record<string, string | undefined> = typeof process === 'undefined' ? {} : process.env): boolean {
  if (typeof (globalThis as { EdgeRuntime?: unknown }).EdgeRuntime !== 'undefined' || env.NEXT_RUNTIME === 'edge') return true
  return Boolean(env.VERCEL || env.AWS_LAMBDA_FUNCTION_NAME || env.NETLIFY)
}

function clampWait(n: number | undefined): number {
  if (n === undefined || !Number.isFinite(n) || n <= 0) return 0
  return Math.min(Math.floor(n), maxApprovalWait)
}

/**
 * Reads the credential of a request, as `authhttp.Middleware` does: the
 * `Authorization` header first, with `DPoP` for the DPoP scheme, then the
 * `__Host-session` cookie. Returns `undefined` when there is none.
 */
export function credentialOf(req: { headers: Headers }): Credential | undefined {
  const authorization = req.headers.get('authorization')
  if (authorization) {
    const dpop = req.headers.get('dpop')
    return /^dpop\s/i.test(authorization) && dpop ? { authorization, dpop } : { authorization }
  }
  const cookie = readCookie(req.headers.get('cookie'), sessionCookie)
  return cookie ? { cookie } : undefined
}

/**
 * Describes a request for `check`: its method, URL, client address, user
 * agent, and the headers cross-origin protection reads. The address is
 * only the `clientIp` given: it never reads `X-Forwarded-For` or
 * `X-Real-IP`, which any client can send. Use `clientIpReader` with the
 * proxies you trust.
 */
export function requestInfo(req: Request, clientIp?: string): CheckRequestInfo {
  const info: CheckRequestInfo = { method: req.method, url: req.url }
  if (clientIp) info.client_ip = clientIp
  const ua = req.headers.get('user-agent')
  if (ua) info.user_agent = ua
  const origin = req.headers.get('origin')
  if (origin) info.origin = origin
  const site = req.headers.get('sec-fetch-site')
  if (site) info.sec_fetch_site = site
  return info
}

/** Returns the value of cookie `name` in a `Cookie` header. */
export function readCookie(header: string | null | undefined, name: string): string | undefined {
  if (!header) return undefined
  for (const part of header.split(';')) {
    const i = part.indexOf('=')
    if (i < 0) continue
    if (part.slice(0, i).trim() === name) return part.slice(i + 1).trim()
  }
  return undefined
}

/** The problem a request without a credential gets, without calling the server. */
export const signedOut: CheckResult = { allowed: false, problem: unauthenticated, set_cookies: [], headers: {} }

function isProblem(res: Response): boolean {
  return (res.headers.get('content-type') ?? '').startsWith('application/problem+json')
}

function onlyCredential(c: Credential): Credential {
  const n = Number(Boolean(c?.cookie)) + Number(Boolean(c?.authorization))
  if (n !== 1) throw new TypeError('tensile: a credential holds exactly one of cookie or authorization')
  if (c.cookie) return { cookie: c.cookie }
  return c.dpop ? { authorization: c.authorization!, dpop: c.dpop } : { authorization: c.authorization! }
}

/** Encodes a subject for the `Tensile-Subject` header of a GET: base64url of its JSON. */
export function encodeSubject(c: Credential): string {
  const bytes = new TextEncoder().encode(JSON.stringify(c))
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** Compares two versions such as `0.1.0` and `v0.2.0-rc.1`, ignoring pre-release parts. */
export function compareVersions(a: string, b: string): number {
  const parse = (v: string) => v.replace(/^v/, '').split(/[-+]/)[0].split('.').map(n => Number(n) || 0)
  const [x, y] = [parse(a), parse(b)]
  for (let i = 0; i < 3; i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0)
    if (d) return Math.sign(d)
  }
  return 0
}

export { problem, ProblemError, serverURL, type Problem }
