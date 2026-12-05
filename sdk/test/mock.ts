// A mock tensile-auth server for the SDK's tests and the example app.
//
// It follows docs/design/server.md: the /v1 app API with app keys,
// `/v1/check` with needs, approvals, cookie rotation, and cross-origin
// protection, and enough of the /auth browser routes for passkey sign-up,
// sign-in, step-up, sign-out, and approvals. It doesn't verify WebAuthn
// signatures: it checks the challenge, the origin, and the credential ID
// only. Never run it anywhere but a test.

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import { Readable } from 'node:stream'

import type { Action, Agent, CheckRequest, Credential, Principal, Session as SessionJSON, WireNeed } from '../src/api.ts'
import { preferWait } from '../src/core.ts'
import type { Assurance, Problem } from '../src/problem.ts'

type Json = Record<string, unknown>

export interface MockOptions {
  /** The app keys the server accepts. Defaults to `['tsx_test']`. */
  appKeys?: string[]
  /** The app's public origins. Defaults to `['http://localhost:3000']`. */
  origins?: string[]
  /** How long a step-up stays fresh, in seconds. Defaults to 300. */
  freshSeconds?: number
  /** The server version `/v1/meta` reports. */
  version?: string
  /**
   * Answers as a server from before `Prefer` on `/v1/check`: every
   * refusal offers `wait=60`, whatever the check sent. Otherwise the
   * refusal offers the check's `Prefer: wait=N`, and no wait without it.
   * The mock never holds a check either way.
   */
  olderServer?: boolean
}

interface Session {
  id: string
  token: string
  user: string
  kind: Principal['kind']
  agent: string | null
  parent: string | null
  depth: number
  scopes: string[]
  methods: string[]
  assurance: Assurance
  name?: string
  createdAt: Date
  authenticatedAt: Date
  expiresAt: Date
  revoked: boolean
  /** The next check rotates the cookie. */
  rotateDue: boolean
}

interface StoredApproval {
  id: string
  user: string
  session: string
  action: Action
  need: WireNeed
  state: 'pending' | 'approved' | 'denied' | 'redeemed'
  expiresAt: Date
}

/** A recorded call to the server, for assertions. */
export interface MockCall {
  method: string
  path: string
  headers: Record<string, string>
  body?: unknown
}

const rank: Record<Assurance, number> = { none: 0, recovering: 1, single: 2, multi: 3 }

const id = (prefix: string) => prefix + crypto.randomUUID().replace(/-/g, '').slice(0, 20)
const b64url = (b: Uint8Array) => Buffer.from(b).toString('base64url')

function problem(status: number, code: string, title: string, extra: Json = {}): Problem {
  return { type: `urn:tensile:auth:problem:${code}`, title, status, code, ...extra } as Problem
}

function json(body: unknown, status = 200, headers: HeadersInit = {}): Response {
  const h = new Headers(headers)
  h.set('content-type', 'application/json')
  return new Response(JSON.stringify(body), { status, headers: h })
}

function problemResponse(p: Problem, headers: HeadersInit = {}): Response {
  const h = new Headers(headers)
  h.set('content-type', 'application/problem+json')
  h.set('cache-control', 'no-store')
  return new Response(JSON.stringify(p), { status: p.status, headers: h })
}

function cookieOf(header: string | null, name: string): string | undefined {
  for (const part of (header ?? '').split(';')) {
    const i = part.indexOf('=')
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim()
  }
  return undefined
}

const setSession = (token: string, expires: Date) =>
  `__Host-session=${token}; Path=/; Expires=${expires.toUTCString()}; Secure; HttpOnly; SameSite=Lax`
const clearSession = '__Host-session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax'

/** Creates a mock server. `handle` is its Fetch API handler; `listen` serves it over HTTP. */
export function createMock(o: MockOptions = {}) {
  const appKeys = new Set(o.appKeys ?? ['tsx_test'])
  const origins = new Set(o.origins ?? ['http://localhost:3000'])
  const freshMs = (o.freshSeconds ?? 300) * 1000
  const sessions = new Map<string, Session>() // by token
  const users = new Map<string, { id: string; name: string; email: { address: string; verified: boolean } | null }>()
  const agents = new Map<string, Agent>()
  const credentials = new Map<string, string>() // credential ID to user
  const pending = new Map<string, { challenge: string; kind: 'sign-up' | 'sign-in' | 'step-up' | 'approval'; name?: string; approval?: string }>()
  const approvals = new Map<string, StoredApproval>()
  const calls: MockCall[] = []
  // The event stream: open streams, and whether new ones are served.
  const streams = new Set<ReadableStreamDefaultController<Uint8Array>>()
  let streamsUp = true
  const enc = new TextEncoder()
  function publish() {
    for (const c of streams) c.enqueue(enc.encode('event: invalidate\ndata: {}\n\n'))
  }
  function dropStreams() {
    for (const c of streams) c.close()
    streams.clear()
  }
  let now = () => new Date()

  function newSession(user: string, init: Partial<Session> = {}): Session {
    const t = now()
    const s: Session = {
      id: id('ses_'), token: id(init.kind === 'agent' ? 'tsa_' : 'tss_'), user, kind: 'human', agent: null, parent: null, depth: 0,
      scopes: [], methods: ['passkey'], assurance: 'single', createdAt: t, authenticatedAt: t,
      expiresAt: new Date(t.getTime() + 24 * 3600_000), revoked: false, rotateDue: false, ...init,
    }
    sessions.set(s.token, s)
    return s
  }

  function principal(s: Session): Principal {
    return {
      user: s.user, session: s.id, kind: s.kind, agent: s.agent, scopes: s.scopes, assurance: s.assurance, methods: s.methods,
      authenticated_at: s.authenticatedAt.toISOString(), expires_at: s.expiresAt.toISOString(),
    }
  }

  // freshUntil is the Tensile-Auth-Fresh-Until header authhttp sets.
  function freshUntil(s: Session): string | undefined {
    const fresh = s.kind === 'human' ? new Date(s.authenticatedAt.getTime() + freshMs) : undefined
    return fresh && fresh > now() ? fresh.toISOString() : undefined
  }

  function live(token: string | undefined): Session | undefined {
    const s = token ? sessions.get(token) : undefined
    return s && !s.revoked && s.expiresAt > now() ? s : undefined
  }

  // authenticate applies authhttp.Middleware's credential rules.
  function authenticate(c: Credential | undefined): { s?: Session; p?: Problem; clear?: boolean } {
    const unauth = problem(401, 'unauthenticated', 'Sign in to continue', { fix: 'Sign in again.' })
    if (!c) return { p: unauth }
    if (c.cookie) {
      const s = live(c.cookie)
      if (!s) return { p: unauth, clear: true }
      if (s.kind !== 'human') return { p: unauth } // only human sessions come from cookies (invariant 69)
      return { s }
    }
    const [scheme, token] = (c.authorization ?? '').split(/\s+/, 2)
    if (!/^(bearer|token|dpop)$/i.test(scheme ?? '')) return { p: unauth }
    const s = live(token)
    if (!s) return { p: unauth }
    return { s }
  }

  function refuse(code: string, status: number, title: string, need: WireNeed, extra: Json = {}): Problem {
    return problem(status, code, title, {
      fix: code === 'human_required' ? 'Ask the person to approve it.' : 'Confirm it\'s you, then try again.',
      challenge: {
        action: need.action, assurance: need.assurance ?? 'single', human: need.human || undefined,
        within_seconds: need.within_seconds, scopes: need.scopes, satisfy_with: ['passkey'], begin: '/auth/passkey/step-up/begin',
        ...extra,
      },
    })
  }

  // require mirrors svc.Require.
  function require(s: Session, need: WireNeed): Problem | undefined {
    const human = s.kind === 'human'
    if ((need.human || need.within_seconds) && !human) return refuse('human_required', 403, 'Only a person can do this', need)
    if (need.assurance && rank[s.assurance] < rank[need.assurance]) return refuse('stronger_factor_required', 403, 'Use a stronger way to sign in', need)
    if (need.within_seconds && now().getTime() - s.authenticatedAt.getTime() > need.within_seconds * 1000) {
      return refuse('step_up_required', 403, 'Confirm it\'s you', need)
    }
    const missing = (need.scopes ?? []).filter(x => !s.scopes.includes(x))
    if (missing.length) return problem(403, 'scope_missing', 'A permission is missing', { fix: `Ask for ${missing.join(', ')}.` })
    return undefined
  }

  const sameAction = (a: Action, b: Action) =>
    JSON.stringify([a.kind, a.resource ?? '', Object.entries(a.params ?? {}).sort(), a.summary]) ===
    JSON.stringify([b.kind, b.resource ?? '', Object.entries(b.params ?? {}).sort(), b.summary])

  function newApproval(s: Session, action: Action, need: WireNeed): StoredApproval {
    const a: StoredApproval = { id: id('apr_'), user: s.user, session: s.id, action, need, state: 'pending', expiresAt: new Date(now().getTime() + 300_000) }
    approvals.set(a.id, a)
    return a
  }

  function check(body: CheckRequest, prefer: number): Response {
    const cookies: string[] = []
    const headers: Record<string, string> = {}
    const refused = (p: Problem) => json({ allowed: false, problem: p, set_cookies: cookies, headers })
    // A URL that doesn't parse, or an origin outside origins, is a
    // refusal, never a 400.
    let url: URL
    try {
      url = new URL(body.request.url)
    } catch {
      url = new URL('invalid:')
    }
    if (!origins.has(url.origin)) return refused(problem(403, 'origin_not_allowed', 'The request\'s origin isn\'t one of this app\'s'))
    const c = body.credential
    if (!c || Number(Boolean(c.cookie)) + Number(Boolean(c.authorization)) !== 1) {
      return problemResponse(problem(400, 'invalid_request', 'credential holds exactly one of cookie or authorization'))
    }
    // Cross-origin protection for cookie requests, as http.CrossOriginProtection.
    if (c.cookie && !['GET', 'HEAD', 'OPTIONS'].includes((body.request.method ?? 'GET').toUpperCase())) {
      const site = body.request.sec_fetch_site
      const origin = body.request.origin
      if ((site && site !== 'same-origin' && site !== 'none') || (!site && origin && !origins.has(origin))) {
        return refused(problem(403, 'cross_origin', 'Request blocked', { fix: 'Send the request from this site\'s own pages.' }))
      }
    }
    const a = authenticate(c)
    if (!a.s) {
      if (a.clear) cookies.push(clearSession)
      return refused(a.p!)
    }
    let s = a.s
    if (c.cookie && s.rotateDue) {
      sessions.delete(s.token)
      s = { ...s, token: id('tss_'), rotateDue: false }
      sessions.set(s.token, s)
      cookies.push(setSession(s.token, s.expiresAt))
    }
    const p = principal(s)
    const fresh = freshUntil(s)
    if (fresh) headers['Tensile-Auth-Fresh-Until'] = fresh
    if (body.need) {
      let refusal = require(s, body.need)
      if (refusal && body.approval && s.kind === 'agent' && refusal.code === 'human_required') {
        if (body.approval.id) {
          const ap = approvals.get(body.approval.id)
          const ok = ap && ap.session === s.id && ap.state === 'approved' && ap.expiresAt > now() && sameAction(ap.action, body.approval.action)
          if (ok) {
            ap.state = 'redeemed' // once (invariant 118)
            refusal = undefined
          } else {
            refusal = problem(403, 'approval_invalid', 'That approval doesn\'t work', { fix: 'Ask for a new approval.' })
          }
        } else {
          const ap = newApproval(s, body.approval.action, body.need)
          const wait = o.olderServer ? 60 : prefer
          refusal.challenge!.approval = {
            id: ap.id, url: `${url.origin}/approve/${ap.id}`, summary: ap.action.summary ?? '', expires_in: 300, ...(wait > 0 ? { wait_hint: `wait=${wait}` } : {}),
          }
        }
      }
      if (refusal) return refused(refusal)
    }
    return json({ allowed: true, principal: p, set_cookies: cookies, headers })
  }

  function subjectOf(req: Request, body: Json | undefined): { s?: Session; p?: Problem } {
    let c = body?.subject as Credential | undefined
    const header = req.headers.get('tensile-subject')
    if (!c && header) c = JSON.parse(Buffer.from(header, 'base64url').toString()) as Credential
    if (!c) return { p: problem(400, 'subject_required', 'The call needs the person\'s credential in subject') }
    return authenticate(c)
  }

  async function v1(req: Request, path: string): Promise<Response> {
    if (path === '/v1/openapi.json') return json({ openapi: '3.1.0', info: { title: 'tensile-auth mock', version: o.version ?? '0.1.0' }, paths: {} })
    if (!appKeys.has(req.headers.get('tensile-app-key') ?? '')) {
      return problemResponse(problem(401, 'app_key_invalid', 'The app key is missing or revoked'))
    }
    const body = req.method === 'POST' ? (await req.json().catch(() => undefined)) as Json | undefined : undefined
    calls.push({ method: req.method, path, headers: Object.fromEntries(req.headers), body })
    if (req.method === 'POST' && path === '/v1/check') return check(body as unknown as CheckRequest, preferWait(req.headers.get('prefer')))
    if (req.method === 'GET' && path === '/v1/events/stream') {
      if (!streamsUp) {
        const r = problemResponse(problem(503, 'unavailable', 'The server can\'t hear every change right now'))
        r.headers.set('retry-after', '1')
        return r
      }
      let self: ReadableStreamDefaultController<Uint8Array>
      const body = new ReadableStream<Uint8Array>({
        start(c) {
          self = c
          streams.add(c)
          c.enqueue(enc.encode('retry: 1000\nevent: ready\ndata: {}\n\n'))
        },
        cancel() {
          streams.delete(self)
        },
      })
      return new Response(body, { headers: { 'content-type': 'text/event-stream', 'cache-control': 'no-store' } })
    }
    if (req.method === 'GET' && path === '/v1/meta') return json({ version: o.version ?? '0.1.0', api_versions: ['v1'], preset: 'standard@1' })
    let m = /^\/v1\/users\/([^/]+)$/.exec(path)
    if (req.method === 'GET' && m) {
      const u = users.get(decodeURIComponent(m[1]))
      if (!u) return problemResponse(problem(404, 'not_found', 'No such user'))
      const own = [...sessions.values()].filter(s => s.user === u.id && !s.revoked)
      return json({
        id: u.id, email: u.email?.address ?? null, email_verified: u.email?.verified ?? false, live_sessions: own.length,
        agents: [...agents.values()].filter(a => a.owner === u.id).length, last_seen_at: own.length ? now().toISOString() : null,
      })
    }
    // Calls on a person's behalf: the subject authenticates, and the app key alone never acts.
    const sub = subjectOf(req, body)
    if (path.startsWith('/v1/agents') || path === '/v1/approvals' || path === '/v1/sessions/tree') {
      if (!sub.s) return problemResponse(sub.p!)
    }
    const s = sub.s!
    if (req.method === 'POST' && path === '/v1/agents') {
      if (s.kind !== 'human') return problemResponse(problem(403, 'human_required', 'Only a person can create agents'))
      const scopes = (body?.scopes as string[]) ?? []
      if (scopes.some(x => !s.scopes.includes(x))) return problemResponse(problem(403, 'scope_missing', 'An agent can\'t hold scopes its owner lacks'))
      const agent: Agent = { id: id('agt_'), owner: s.user, name: String(body?.name ?? ''), scopes, created_at: now().toISOString() }
      agents.set(agent.id, agent)
      return json(agent, 201)
    }
    m = /^\/v1\/agents\/([^/]+)\/delegate$/.exec(path)
    if (req.method === 'POST' && m) {
      const agent = agents.get(decodeURIComponent(m[1]))
      if (s.kind !== 'human') return problemResponse(problem(403, 'human_required', 'Only a person can delegate to an agent'))
      if (!agent || agent.owner !== s.user) return problemResponse(problem(404, 'agent_not_found', 'No such agent'))
      const scopes = (body?.scopes as string[]) ?? []
      const t = new Date(now().getTime() + (Number(body?.ttl_seconds) || 3600) * 1000)
      const child = newSession(s.user, {
        kind: 'agent', agent: agent.id, parent: s.id, depth: 1, scopes, methods: s.methods, assurance: s.assurance,
        authenticatedAt: s.authenticatedAt, expiresAt: t, name: body?.name as string | undefined,
      })
      return json({ token: child.token, session: child.id, agent: agent.id, scopes, expires_at: t.toISOString() }, 201)
    }
    if (req.method === 'POST' && path === '/v1/approvals') {
      if (s.kind !== 'agent') return problemResponse(problem(403, 'agent_required', 'Only an agent asks for approvals'))
      const ap = newApproval(s, body?.action as Action, body?.need as WireNeed)
      return json({ id: ap.id, state: ap.state, expires_at: ap.expiresAt.toISOString(), url: `${[...origins][0]}/approve/${ap.id}` }, 201)
    }
    if (req.method === 'GET' && path === '/v1/sessions/tree') {
      const own = [...sessions.values()].filter(x => x.user === s.user && !x.revoked)
      const node = (x: Session): SessionJSON => ({
        id: x.id, kind: x.kind, agent: x.agent, parent: x.parent, ...(x.name ? { name: x.name } : {}), scopes: x.scopes,
        created_at: x.createdAt.toISOString(), last_seen_at: x.createdAt.toISOString(), expires_at: x.expiresAt.toISOString(),
        children: own.filter(y => y.parent === x.id).map(node),
      })
      return json({ sessions: own.filter(x => !x.parent).map(node) })
    }
    return new Response('404 page not found\n', { status: 404, headers: { 'content-type': 'text/plain; charset=utf-8' } })
  }

  // The browser routes. Cookie requests that change state must be same-origin.
  async function browser(req: Request, path: string): Promise<Response> {
    const cookie = cookieOf(req.headers.get('cookie'), '__Host-session')
    const unsafe = !['GET', 'HEAD', 'OPTIONS'].includes(req.method)
    const site = req.headers.get('sec-fetch-site')
    if (unsafe && site && site !== 'same-origin' && site !== 'none') {
      return problemResponse(problem(403, 'cross_origin', 'Request blocked'))
    }
    const body = unsafe ? (await req.json().catch(() => ({}))) as Json : {}
    const rpId = new URL([...origins][0]).hostname

    if (path === '/auth/echo') {
      // For proxy tests: what reached the server.
      const h = new Headers({ 'content-type': 'application/json', 'cache-control': 'no-store', 'x-internal': 'secret', 'tensile-app-key': 'tsx_leak' })
      h.append('set-cookie', '__Host-session=echoed; Path=/; Secure; HttpOnly; SameSite=Lax')
      h.append('set-cookie', 'tracking=1; Path=/')
      return new Response(JSON.stringify({ method: req.method, url: req.url, headers: Object.fromEntries(req.headers), body }), { status: 200, headers: h })
    }
    if (path === '/auth/redirect') return new Response(null, { status: 302, headers: { location: '/v1/check' } })

    const begin = (kind: 'sign-up' | 'sign-in' | 'step-up' | 'approval', extra: Json, more: { name?: string; approval?: string } = {}) => {
      const challenge = b64url(crypto.getRandomValues(new Uint8Array(32)))
      const pid = id('pnd_')
      pending.set(pid, { challenge, kind, ...more })
      return json({ publicKey: { challenge, timeout: 60000, userVerification: 'preferred', ...extra } }, 200, {
        'set-cookie': `__Host-pending=${pid}; Path=/; Max-Age=300; Secure; HttpOnly; SameSite=Lax`,
      })
    }
    // finish checks the pending ceremony's challenge and origin, and returns the credential ID.
    const finish = (kind: string): { cred?: string; p?: Problem; pend?: { name?: string; approval?: string } } => {
      const pid = cookieOf(req.headers.get('cookie'), '__Host-pending')
      const pend = pid ? pending.get(pid) : undefined
      if (pid) pending.delete(pid)
      const reject = { p: problem(401, 'factor_rejected', 'That didn\'t work', { fix: 'Try again.' }) }
      if (!pend || pend.kind !== kind) return reject
      const resp = body.response as Json | undefined
      try {
        const client = JSON.parse(Buffer.from(String(resp?.clientDataJSON), 'base64url').toString()) as Json
        if (client.challenge !== pend.challenge || !origins.has(String(client.origin))) return reject
      } catch {
        return reject
      }
      return { cred: String(body.id), pend }
    }
    const signedIn = (s: Session, data: Json) => json(data, 200, {
      'set-cookie': setSession(s.token, s.expiresAt), 'tensile-auth-fresh-until': new Date(s.authenticatedAt.getTime() + freshMs).toISOString(),
    })

    switch (`${req.method} ${path}`) {
      case 'POST /auth/passkey/sign-up/begin': {
        const name = String(body.name ?? '').trim()
        if (!name) return problemResponse(problem(400, 'invalid_input', 'Enter a name'))
        const uid = b64url(crypto.getRandomValues(new Uint8Array(16)))
        return begin('sign-up', {
          rp: { id: rpId, name: 'Mock' }, user: { id: uid, name, displayName: name },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
          authenticatorSelection: { residentKey: 'required', userVerification: 'preferred' }, attestation: 'none', excludeCredentials: [],
        }, { name })
      }
      case 'POST /auth/passkey/sign-up/finish': {
        const f = finish('sign-up')
        if (!f.cred) return problemResponse(f.p!)
        const user = id('usr_')
        users.set(user, { id: user, name: f.pend!.name ?? '', email: null })
        credentials.set(f.cred, user)
        return signedIn(newSession(user), { user })
      }
      case 'POST /auth/passkey/sign-in/begin':
        return begin('sign-in', { rpId, allowCredentials: [] })
      case 'POST /auth/passkey/sign-in/finish': {
        const f = finish('sign-in')
        const user = f.cred ? credentials.get(f.cred) : undefined
        if (!user) return problemResponse(f.p ?? problem(401, 'factor_rejected', 'That didn\'t work'))
        return signedIn(newSession(user), { user })
      }
      case 'POST /auth/passkey/step-up/begin': {
        const s = live(cookie)
        if (!s) return problemResponse(problem(401, 'unauthenticated', 'Sign in to continue'))
        return begin('step-up', { rpId, allowCredentials: [...credentials].filter(([, u]) => u === s.user).map(([c]) => ({ type: 'public-key', id: c })) })
      }
      case 'POST /auth/passkey/step-up/finish': {
        const s = live(cookie)
        const f = finish('step-up')
        if (!s || !f.cred || credentials.get(f.cred) !== s.user) return problemResponse(f.p ?? problem(401, 'factor_rejected', 'That didn\'t work'))
        s.authenticatedAt = now()
        return signedIn(s, { user: s.user })
      }
      case 'POST /auth/sessions/revoke-others': {
        const s = live(cookie)
        if (!s || s.kind !== 'human') return problemResponse(problem(401, 'unauthenticated', 'Sign in to continue'))
        for (const x of sessions.values()) if (x.user === s.user && x.id !== s.id && !x.revoked) x.revoked = true
        publish()
        return new Response(null, { status: 204 })
      }
      case 'GET /auth/session': {
        const s = live(cookie)
        if (!s) return problemResponse(problem(401, 'unauthenticated', 'Sign in to continue'))
        return json({ user: s.user, session: s.id })
      }
      case 'POST /auth/sign-out': {
        const s = live(cookie)
        if (s) s.revoked = true
        publish()
        return new Response(null, { status: 204, headers: { 'set-cookie': clearSession } })
      }
    }

    const m = /^\/auth\/approvals\/([^/]+)(?:\/(begin|finish|deny))?$/.exec(path)
    if (m) {
      const s = live(cookie)
      const ap = approvals.get(m[1])
      if (!s || s.kind !== 'human') return problemResponse(problem(401, 'unauthenticated', 'Sign in to continue'))
      if (!ap || ap.user !== s.user) return problemResponse(problem(404, 'approval_not_found', 'No such approval'))
      // As authroutes answers: the approval on GET, and only the new state on a decision.
      const view = () => ({ id: ap.id, state: ap.state, agent: null, action: ap.action, expiresAt: ap.expiresAt.toISOString() })
      if (req.method === 'GET' && !m[2]) return json(view())
      if (req.method === 'POST' && m[2] === 'deny') {
        ap.state = 'denied'
        return json({ state: 'denied' })
      }
      if (req.method === 'POST' && m[2] === 'begin') {
        if (ap.state !== 'pending') return problemResponse(problem(409, 'approval_settled', 'This request was already answered'))
        return begin('approval', { rpId, allowCredentials: [...credentials].filter(([, u]) => u === s.user).map(([c]) => ({ type: 'public-key', id: c })) }, { approval: ap.id })
      }
      if (req.method === 'POST' && m[2] === 'finish') {
        const f = finish('approval')
        if (!f.cred || credentials.get(f.cred) !== s.user || f.pend?.approval !== ap.id) return problemResponse(f.p ?? problem(401, 'factor_rejected', 'That didn\'t work'))
        ap.state = 'approved'
        return json({ state: 'approved' })
      }
    }
    return problemResponse(problem(404, 'not_found', 'No such route'))
  }

  async function handle(req: Request): Promise<Response> {
    const path = new URL(req.url).pathname
    if (path.startsWith('/v1/')) return v1(req, path)
    if (path.startsWith('/auth/')) return browser(req, path)
    return new Response('404 page not found\n', { status: 404, headers: { 'content-type': 'text/plain; charset=utf-8' } })
  }

  return {
    handle,
    calls,
    /** The app's origins; tests may add one. */
    origins,
    sessions,
    approvals,
    /** A fetch that serves this mock in-process, for createTensile. */
    fetch: (async (input: string | URL | Request, init?: RequestInit) => handle(new Request(input, init))) as typeof globalThis.fetch,
    /** Creates a user. */
    addUser(name = 'Alice', email: { address: string; verified: boolean } | null = null) {
      const user = id('usr_')
      users.set(user, { id: user, name, email })
      return user
    },
    /** Signs a user in directly and returns the session. */
    signIn(user: string, init: Partial<Session> = {}) {
      return newSession(user, init)
    },
    /** Creates an agent for a user and returns an agent session. */
    agentSession(user: string, scopes: string[] = []) {
      const agent: Agent = { id: id('agt_'), owner: user, name: 'Test agent', scopes, created_at: now().toISOString() }
      agents.set(agent.id, agent)
      return newSession(user, { kind: 'agent', agent: agent.id, depth: 1, scopes })
    },
    revoke(token: string) {
      const s = sessions.get(token)
      if (s) s.revoked = true
      publish()
    },
    /** Revokes a session without telling the event stream, as a server that missed a change would. */
    revokeQuietly(token: string) {
      const s = sessions.get(token)
      if (s) s.revoked = true
    },
    /** Ends every event stream. With `up` false, new ones answer 503, as while the server's watcher can't listen. */
    dropStreams(up = true) {
      streamsUp = up
      dropStreams()
    },
    /** How many event streams are open. */
    get openStreams() {
      return streams.size
    },
    approve(approvalId: string) {
      const ap = approvals.get(approvalId)
      if (ap) ap.state = 'approved'
    },
    setClock(fn: () => Date) {
      now = fn
    },
    /** Serves the mock on `port` (0 picks one) on 127.0.0.1. */
    async listen(port = 0): Promise<{ url: string; server: Server; close: () => Promise<void> }> {
      const server = createServer((req, res) => void serveNode(handle, req, res))
      await new Promise<void>(resolve => server.listen(port, '127.0.0.1', resolve))
      const addr = server.address() as { port: number }
      return {
        url: `http://127.0.0.1:${addr.port}`,
        server,
        close: () => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) }),
      }
    },
  }
}

export type Mock = ReturnType<typeof createMock>

export async function serveNode(handle: (r: Request) => Promise<Response>, req: IncomingMessage, res: ServerResponse): Promise<void> {
  const headers = new Headers()
  for (const [k, v] of Object.entries(req.headers)) {
    if (Array.isArray(v)) for (const x of v) headers.append(k, x)
    else if (v !== undefined) headers.set(k, v)
  }
  const hasBody = req.method !== 'GET' && req.method !== 'HEAD'
  const request = new Request(`http://${req.headers.host}${req.url}`, {
    method: req.method, headers,
    body: hasBody ? (Readable.toWeb(req) as ReadableStream) : undefined,
    ...(hasBody ? { duplex: 'half' } : {}),
  } as RequestInit)
  try {
    const out = await handle(request)
    const h: Record<string, string | string[]> = {}
    out.headers.forEach((v, k) => { if (k !== 'set-cookie') h[k] = v })
    const cookies = out.headers.getSetCookie()
    if (cookies.length) h['set-cookie'] = cookies
    res.writeHead(out.status, h)
    if (out.body) for await (const chunk of out.body as unknown as AsyncIterable<Uint8Array>) res.write(chunk)
    res.end()
  } catch (err) {
    res.writeHead(500, { 'content-type': 'text/plain' })
    res.end(String(err))
  }
}
