// The contract test: the SDK against the real tensile-auth server, built
// from this repository and run with SQLite. `just sdk-e2e` builds the
// server once and sets TENSILE_AUTH_SERVER_BIN to the binary.
//
// It checks /v1/check with a real app key (signed out, a cookie session
// from a real passkey sign-up, and refusals), the routes that act for a
// person, an agent's approval from request to redeem, the proxy, and the
// Hono adapter.

import assert from 'node:assert/strict'
import { execFile, spawn, type ChildProcess } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer as createHTTPServer, type Server } from 'node:http'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { promisify } from 'node:util'

import { Hono } from 'hono'

import { answerHook, createTensile, TensileError, verifyWebhook, type CheckInput, type HookAnswer, type Tensile } from '../src/index.ts'
import { tensile as honoAdapter, type TensileEnv } from '../src/hono.ts'
import { Passkey } from './passkey.ts'

const bin = process.env.TENSILE_AUTH_SERVER_BIN
const run = promisify(execFile)

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = createServer().listen(0, '127.0.0.1', () => {
      const { port } = s.address() as { port: number }
      s.close(() => resolve(port))
    }).on('error', reject)
  })
}

let dir: string
let server: ChildProcess | undefined
let serverLog = ''
let api: string
let app: string
let appKey: string
let auth: Tensile

// The app's hook endpoint: it verifies each hook and answers with
// answerHook. A test sets `hookAnswer` to decide the next sign-ups.
let hookServer: Server
let hookSecret = ''
const hookCalls: string[] = []
type Answering = (type: string) => HookAnswer | 'unsigned' | 'wrong-id'
const defaultAnswer: Answering = type => (type === 'sign_up' ? { allow: true } : { scopes: [] })
let hookAnswer: Answering = defaultAnswer

before(async () => {
  if (!bin) throw new Error('set TENSILE_AUTH_SERVER_BIN to a built tensile-auth-server, or run just sdk-e2e')
  dir = await mkdtemp(join(tmpdir(), 'tensile-sdk-e2e-'))
  const [apiPort, opsPort, appPort, hookPort] = [await freePort(), await freePort(), await freePort(), await freePort()]
  hookServer = createHTTPServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(c as Buffer)
    const request = new Request(`http://127.0.0.1:${hookPort}${req.url}`, {
      method: 'POST', headers: req.headers as Record<string, string>, body: Buffer.concat(chunks),
    })
    try {
      const ev = await verifyWebhook(request, { secret: hookSecret })
      hookCalls.push(ev.type)
      const a = hookAnswer(ev.type)
      const answer = a === 'unsigned'
        ? new Response(JSON.stringify({ allow: true }), { headers: { 'content-type': 'application/json' } })
        : a === 'wrong-id'
          ? await answerHook({ id: 'msg_recorded_earlier' }, { allow: true }, { secret: hookSecret })
          : await answerHook(ev, a, { secret: hookSecret })
      res.writeHead(answer.status, Object.fromEntries(answer.headers))
      res.end(await answer.text())
    } catch {
      res.writeHead(400).end()
    }
  })
  await new Promise<void>(r => hookServer.listen(hookPort, '127.0.0.1', r))
  api = `http://127.0.0.1:${apiPort}`
  app = `http://localhost:${appPort}`
  const config = join(dir, 'config.toml')
  await writeFile(config, [
    `database_url = "sqlite://${join(dir, 'auth.db')}"`,
    `origins = ["${app}"]`,
    `master_key = "${randomBytes(32).toString('base64')}"`,
    `preset = "passkey-only@1"`,
    `listen = "127.0.0.1:${apiPort}"`,
    `ops_listen = "127.0.0.1:${opsPort}"`,
    `[passwords]`, `enabled = false`,
    `[hooks]`, `url = "http://127.0.0.1:${hookPort}/hooks/auth"`,
    `[log]`, `format = "text"`,
  ].join('\n') + '\n', { mode: 0o600 })
  const env = { PATH: process.env.PATH ?? '', HOME: dir }
  await run(bin, ['migrate', '--config', config], { env })
  const created = await run(bin, ['app-key', 'create', 'sdk-e2e', '--config', config], { env })
  appKey = /tsx_\S+/.exec(created.stdout)?.[0] ?? ''
  assert.ok(appKey, `app-key create printed no key: ${created.stdout}`)

  server = spawn(bin, ['serve', '--config', config], { env, stdio: ['ignore', 'pipe', 'pipe'] })
  server.stdout!.on('data', d => { serverLog += d })
  server.stderr!.on('data', d => { serverLog += d })
  for (let i = 0; ; i++) {
    if (server.exitCode !== null) throw new Error(`the server exited:\n${serverLog}`)
    if (await fetch(`http://127.0.0.1:${opsPort}/readyz`).then(r => r.ok, () => false)) break
    if (i > 100) throw new Error(`the server wasn't ready after 10 seconds:\n${serverLog}`)
    await new Promise(r => setTimeout(r, 100))
  }
  hookSecret = (await run(bin, ['keys', 'webhook-secret', '--config', config], { env })).stdout.trim().split('\n')[0]
  assert.match(hookSecret, /^whsec_/)
  auth = createTensile({ url: api, appKey, warn: () => {} })
})

after(async () => {
  server?.kill()
  hookServer?.close()
  if (dir) await rm(dir, { recursive: true, force: true })
})

// A browser on the app's origin: it calls the app's proxy and keeps the
// cookies the proxy forwards, as a cookie jar does. Each has its own
// address, so the server's per-client limits on sign-up don't add up
// across tests.
let browsers = 0
class Browser {
  readonly cookies = new Map<string, string>()
  readonly ip = `198.51.100.${++browsers}`
  readonly passkey = new Passkey(app, 'localhost')
  readonly proxy = () => auth.proxy()

  cookieHeader(): string {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ')
  }

  async call(method: string, path: string, o: { body?: unknown; site?: 'same-origin' | 'cross-site'; headers?: Record<string, string> } = {}): Promise<Response> {
    const site = o.site ?? 'same-origin'
    const headers: Record<string, string> = {
      'sec-fetch-site': site, origin: site === 'cross-site' ? 'https://evil.example' : app, ...o.headers,
    }
    if (this.cookies.size) headers.cookie = this.cookieHeader()
    if (o.body !== undefined) headers['content-type'] = 'application/json'
    const res = await this.proxy()(new Request(app + path, { method, headers, body: o.body === undefined ? undefined : JSON.stringify(o.body) }), { clientIp: this.ip })
    for (const c of res.headers.getSetCookie()) {
      const [pair, ...attrs] = c.split(';')
      const i = pair.indexOf('=')
      const name = pair.slice(0, i).trim()
      const gone = attrs.some(a => /^\s*max-age=(0|-)/i.test(a)) || pair.slice(i + 1).trim() === ''
      if (gone) this.cookies.delete(name)
      else this.cookies.set(name, pair.slice(i + 1).trim())
    }
    return res
  }

  async must(path: string, body: unknown): Promise<unknown> {
    const res = await this.call('POST', path, { body })
    const text = await res.text()
    assert.ok(res.ok, `POST ${path} answered ${res.status} ${text}`)
    return text ? JSON.parse(text) : undefined
  }

  async signUp(name: string): Promise<void> {
    const options = await this.must('/auth/passkey/sign-up/begin', { name })
    await this.must('/auth/passkey/sign-up/finish', this.passkey.create(options as never))
    assert.ok(this.cookies.get('__Host-session'), 'sign-up set no __Host-session cookie')
  }

  get session(): string {
    return this.cookies.get('__Host-session')!
  }
}

const req = (method: string, path: string, more: Partial<CheckInput['request']> = {}) => ({ method, url: app + path, ...more })

test('meta reports the server and its preset', async () => {
  const m = await auth.meta()
  assert.ok(m.api_versions.includes('v1'))
  assert.equal(m.preset, 'passkey-only@1')
  assert.equal(typeof m.version, 'string')
})

test('a bad app key is a TensileError, never a decision', async () => {
  const bad = createTensile({ url: api, appKey: 'tsx_' + 'A'.repeat(49), warn: () => {} })
  await assert.rejects(bad.check({ credential: { cookie: 'tss_x' }, request: req('GET', '/') }), (e: unknown) => {
    assert.ok(e instanceof TensileError)
    assert.equal(e.kind, 'app_key')
    assert.equal(e.problem?.code, 'app_key_invalid')
    return true
  })
})

test('signed out: a credential the server doesn\'t know is refused as unauthenticated', async () => {
  for (const credential of [{ cookie: 'tss_nope' }, { authorization: 'Bearer tsa_nope' }]) {
    const r = await auth.check({ credential, request: req('GET', '/repos'), need: { action: 'repo.read' } })
    assert.equal(r.allowed, false, JSON.stringify(credential))
    if (!r.allowed) assert.equal(r.problem.code, 'unauthenticated')
  }
})

test('signed out: the Hono adapter treats no cookie and a stale cookie as anonymous, and a need refuses them', async () => {
  const h = new Hono<TensileEnv>()
  const a = honoAdapter({ url: api, appKey, warn: () => {} })
  h.get('/me', a.authenticate(), c => c.json({ user: c.get('principal')?.user ?? null }))
  h.get('/repos', a.need({ action: 'repo.read' }), c => c.json({ ok: true }))
  for (const headers of [{}, { cookie: '__Host-session=tss_stale' }] as Record<string, string>[]) {
    const anon = await h.request(app + '/me', { headers })
    assert.equal(anon.status, 200, JSON.stringify(headers))
    assert.deepEqual(await anon.json(), { user: null })
    const refused = await h.request(app + '/repos', { headers })
    assert.equal(refused.status, 401, JSON.stringify(headers))
    assert.equal(((await refused.json()) as { code: string }).code, 'unauthenticated')
  }
})

test('a cookie session from a real passkey sign-up is allowed, through check and the Hono adapter', async () => {
  const b = new Browser()
  await b.signUp('ada')
  const me = await b.call('GET', '/auth/me')
  assert.equal(me.status, 200)
  const meBody = (await me.json()) as Record<string, unknown>

  const r = await auth.check({ credential: { cookie: b.session }, request: req('GET', '/repos') })
  assert.ok(r.allowed, JSON.stringify(r))
  assert.equal(r.principal.kind, 'human')
  assert.equal(r.principal.agent, null)
  assert.match(r.principal.user, /\S/)
  assert.ok(JSON.stringify(meBody).includes(r.principal.user), 'the principal is the person /auth/me reports')
  assert.ok(['none', 'recovering', 'single', 'multi'].includes(r.principal.assurance))

  // A need the fresh passkey session meets.
  const fresh = await auth.check({ credential: { cookie: b.session }, request: req('GET', '/security'), need: { action: 'security.view', human: true, within: '10m' } })
  assert.ok(fresh.allowed, JSON.stringify(fresh))

  const h = new Hono<TensileEnv>()
  const a = honoAdapter({ url: api, appKey, warn: () => {} })
  h.get('/me', a.authenticate(), c => c.json({ user: c.get('principal')?.user }))
  const res = await h.request(app + '/me', { headers: { cookie: `__Host-session=${b.session}` } })
  assert.equal(res.status, 200)
  assert.equal(((await res.json()) as { user: string }).user, r.principal.user)
})

test('refusals are data: cross-site, an origin outside origins, and a missing scope', async () => {
  const b = new Browser()
  await b.signUp('grace')
  const cookie = { cookie: b.session }

  const same = await auth.check({ credential: cookie, request: req('POST', '/repos', { origin: app, sec_fetch_site: 'same-origin' }) })
  assert.ok(same.allowed, JSON.stringify(same))

  const cross = await auth.check({ credential: cookie, request: req('POST', '/repos', { origin: 'https://evil.example', sec_fetch_site: 'cross-site' }) })
  assert.equal(cross.allowed, false)
  if (!cross.allowed) assert.equal(cross.problem.code, 'cross_origin')

  const outside = await auth.check({ credential: cookie, request: { method: 'GET', url: 'https://evil.example/repos' } })
  assert.equal(outside.allowed, false)
  if (!outside.allowed) assert.equal(outside.problem.code, 'origin_not_allowed')

  const scope = await auth.check({ credential: cookie, request: req('GET', '/admin'), need: { action: 'repo.admin', scopes: ['repo:admin'] } })
  assert.equal(scope.allowed, false)
  if (!scope.allowed) assert.equal(scope.problem.status, 403, JSON.stringify(scope.problem))
})

test('the proxy forwards the browser routes and nothing else', async () => {
  const b = new Browser()
  await b.signUp('linus')

  // A client can't send its own app key: the proxy replaces it.
  const forged = await b.call('GET', '/auth/me', { headers: { 'tensile-app-key': 'tsx_forged' } })
  assert.equal(forged.status, 200)

  // The app API never goes through the proxy.
  const v1 = await b.call('POST', '/v1/check', { body: {} })
  assert.equal(v1.status, 404)

  // The server's cross-origin protection reaches the browser through it.
  const cross = await b.call('POST', '/auth/passkey/step-up/begin', { body: {}, site: 'cross-site' })
  assert.equal(cross.status, 403)

  // Step-up and sign-out work through it, and sign-out ends the session.
  const options = await b.must('/auth/passkey/step-up/begin', {})
  await b.must('/auth/passkey/step-up/finish', b.passkey.get(options as never))
  const old = b.session
  const out = await b.call('POST', '/auth/sign-out', { body: {} })
  assert.equal(out.status, 204)
  const after = await auth.check({ credential: { cookie: old }, request: req('GET', '/') })
  assert.equal(after.allowed, false)
  if (!after.allowed) assert.equal(after.problem.code, 'unauthenticated')
})

test('users.get answers the summary of a known user, and undefined for an unknown one', async () => {
  assert.equal(await auth.users.get('usr_unknown'), undefined)
  const b = new Browser()
  await b.signUp('margaret')
  const r = await auth.check({ credential: { cookie: b.session }, request: req('GET', '/') })
  assert.ok(r.allowed)
  const u = await auth.users.get(r.principal.user)
  assert.equal(u?.id, r.principal.user)
  assert.equal(u?.email, null, 'a passkey-only user has no address')
  assert.equal(u?.email_verified, false)
  assert.equal(u?.live_sessions, 1)
  assert.equal(u?.agents, 0)
})

test('calls for a person: an agent, its token, and the session tree', async () => {
  const b = new Browser()
  await b.signUp('ken')
  const me = auth.as({ cookie: b.session })
  const agent = await me.agents.create({ name: 'e2e agent', scopes: [] })
  assert.match(agent.id, /\S/)
  assert.equal(typeof agent.owner, 'string')
  assert.equal(agent.name, 'e2e agent')
  const d = await me.agents.delegate(agent.id, { scopes: [], ttl: '1h' })
  assert.match(d.token, /^tsa_/)
  assert.equal(d.agent, agent.id)
  const tree = await me.sessions.tree()
  assert.equal(tree.length, 1)
  assert.equal(tree[0].kind, 'human')
  assert.equal(tree[0].children.length, 1)
  assert.equal(tree[0].children[0].id, d.session)
  assert.equal(tree[0].children[0].agent, agent.id)
  assert.equal(tree[0].children[0].parent, tree[0].id)
})

test('an agent asks for an approval, the person approves it with a passkey, and the agent redeems it once', async () => {
  const b = new Browser()
  await b.signUp('barbara')
  const me = auth.as({ cookie: b.session })
  const agent = await me.agents.create({ name: 'e2e agent', scopes: [] })
  const { token } = await me.agents.delegate(agent.id, { scopes: [], ttl: '1h' })
  const asAgent = { authorization: `Bearer ${token}` }
  const action = { kind: 'repo.delete', resource: 'repos/1', summary: 'Delete the repository repos/1' }
  const need = { action: 'repo.delete', human: true }
  const request = req('DELETE', '/repos/1')

  // 1. The agent meets a human-only need and gets an approval to wait for.
  const asked = await auth.check({ credential: asAgent, request, need, approval: { action } })
  assert.equal(asked.allowed, false)
  if (asked.allowed) return
  assert.equal(asked.problem.code, 'human_required')
  const approval = asked.problem.challenge?.approval
  assert.ok(approval, `no challenge.approval in ${JSON.stringify(asked.problem)}`)
  assert.equal(approval.summary, action.summary)
  assert.ok(approval.expires_in > 0)

  // Asking again for the same pending action returns the same approval.
  const again = await auth.check({ credential: asAgent, request, need, approval: { action } })
  assert.equal(!again.allowed && again.problem.challenge?.approval?.id, approval.id)

  // Redeeming before the person decides is refused.
  const early = await auth.check({ credential: asAgent, request, need, approval: { id: approval.id, action } })
  assert.equal(!early.allowed && early.problem.code, 'approval_pending')

  // 2. The person approves it through the browser routes with the passkey.
  const view = await b.call('GET', `/auth/approvals/${approval.id}`)
  assert.equal(view.status, 200, await view.clone().text())
  const options = await b.must(`/auth/approvals/${approval.id}/begin`, {})
  const decided = await b.must(`/auth/approvals/${approval.id}/finish`, b.passkey.get(options as never))
  assert.deepEqual(decided, { state: 'approved' })

  // 3. The agent redeems it once, for exactly that action.
  const other = { ...action, resource: 'repos/2', summary: 'Delete the repository repos/2' }
  const wrong = await auth.check({ credential: asAgent, request, need, approval: { id: approval.id, action: other } })
  assert.equal(!wrong.allowed && wrong.problem.code, 'approval_invalid', 'an approval redeems only the action it was asked for')
  const redeemed = await auth.check({ credential: asAgent, request, need, approval: { id: approval.id, action } })
  assert.ok(redeemed.allowed, JSON.stringify(redeemed))
  assert.equal(redeemed.principal.kind, 'agent')
  assert.equal(redeemed.principal.agent, agent.id)

  // 4. A second redeem is refused.
  const twice = await auth.check({ credential: asAgent, request, need, approval: { id: approval.id, action } })
  assert.equal(!twice.allowed && twice.problem.code, 'approval_invalid')
})

test('the cache serves allowed answers while the event stream is up, and a revocation reaches it within 100 ms', async () => {
  let checks = 0
  const counting = ((input: string | URL | Request, init?: RequestInit) => {
    if (String(input instanceof Request ? input.url : input).endsWith('/v1/check')) checks++
    return fetch(input, init)
  }) as typeof globalThis.fetch
  const cached = createTensile({ url: api, appKey, warn: () => {}, cache: true, fetch: counting })
  try {
    assert.equal(cached.cache!.active, false, 'nothing is served before ready')
    const t0 = performance.now()
    while (!cached.cache!.active) {
      assert.ok(performance.now() - t0 < 5000, 'the event stream sent no ready')
      await new Promise(r => setTimeout(r, 5))
    }

    const b = new Browser()
    await b.signUp('frances')
    // Sign-up changes the tables too, and its invalidation may land after
    // the first check, so repeat until a second check comes from the cache.
    const input = { credential: { cookie: b.session }, request: req('GET', '/repos') }
    let hit = false
    for (let i = 0; i < 20 && !hit; i++) {
      const before = checks
      const [x, y] = [await cached.check(input), await cached.check(input)]
      assert.ok(x.allowed && y.allowed)
      hit = checks - before < 2
    }
    assert.ok(hit, 'no check came from the cache')

    // A freshness need always goes to the server.
    const base = checks
    await cached.check({ ...input, need: { action: 'security.view', human: true, within: '10m' } })
    assert.equal(checks, base + 1)

    // Sign-out revokes the session; the server's invalidate clears the cache.
    const out = await b.call('POST', '/auth/sign-out', { body: {} })
    const revokedAt = performance.now()
    assert.equal(out.status, 204)
    while (cached.cache!.size > 0) {
      assert.ok(performance.now() - revokedAt < 100, 'the revocation didn\'t reach the cache within 100 ms')
      await new Promise(r => setTimeout(r, 1))
    }
    const ms = performance.now() - revokedAt
    const after = await cached.check(input)
    assert.equal(after.allowed, false, `refused ${ms.toFixed(1)} ms after the sign-out`)
    if (!after.allowed) assert.equal(after.problem.code, 'unauthenticated')
    assert.equal(checks, base + 2)
    console.log(`# the revocation reached the cache in ${ms.toFixed(1)} ms`)
  } finally {
    cached.close()
  }
})

test('hooks: the server reads answers signed for their webhook-id, and refuses others', async () => {
  try {
    // The app names the user.
    hookAnswer = type => (type === 'sign_up' ? { allow: true, user_id: 'usr_named_by_app' } : { scopes: ['repo:read'] })
    const named = new Browser()
    await named.signUp('named')
    const r = await auth.check({ credential: { cookie: named.session }, request: req('GET', '/'), need: { action: 'repo.read', scopes: ['repo:read'] } })
    assert.ok(r.allowed, JSON.stringify(r))
    assert.equal(r.principal.user, 'usr_named_by_app')
    assert.deepEqual(r.principal.scopes, ['repo:read'], 'the session scopes hook set the scopes')
    assert.ok(hookCalls.includes('sign_up') && hookCalls.includes('session_scopes'))

    // The app refuses the sign-up. The server asks at begin, before a
    // passkey is made.
    hookAnswer = type => (type === 'sign_up' ? { allow: false } : { scopes: [] })
    const refused = new Browser()
    const res = await refused.call('POST', '/auth/passkey/sign-up/begin', { body: { name: 'refused' } })
    assert.equal(res.status, 403)
    assert.equal(((await res.json()) as { code: string }).code, 'signup_rejected')

    // An answer without a signature fails closed, with 503 so the person
    // tries again.
    hookAnswer = () => 'unsigned'
    const unsigned = new Browser()
    const res2 = await unsigned.call('POST', '/auth/passkey/sign-up/begin', { body: { name: 'unsigned' } })
    assert.equal(res2.status, 503)
    assert.equal(unsigned.cookies.get('__Host-session'), undefined)

    // A signed answer for another hook's webhook-id, as a replay would be,
    // fails closed too.
    hookAnswer = () => 'wrong-id'
    const replayed = new Browser()
    const res3 = await replayed.call('POST', '/auth/passkey/sign-up/begin', { body: { name: 'replayed' } })
    assert.equal(res3.status, 503)
  } finally {
    hookAnswer = defaultAnswer
  }
})

// An approvable Hono route on the app, whose handler counts its runs, and
// an agent of a freshly signed-up person that calls it.
async function approvableApp(name: string, options: { approvalWait?: number | string; timeoutMs?: number } = {}) {
  const b = new Browser()
  await b.signUp(name)
  const me = auth.as({ cookie: b.session })
  const agent = await me.agents.create({ name: 'e2e agent', scopes: [] })
  const { token } = await me.agents.delegate(agent.id, { scopes: [], ttl: '1h' })
  const a = honoAdapter({ url: api, appKey, warn: () => {}, ...options })
  const h = new Hono<TensileEnv>()
  let runs = 0
  h.delete('/repos/:id', a.approvable({ action: 'repo.delete', human: true },
    c => ({ kind: 'repo.delete', resource: c.req.param('id') ?? '', summary: `Delete the repository ${c.req.param('id')}` })),
  c => { runs++; return c.json({ by: c.get('principal')?.agent }) })
  const call = async (headers: Record<string, string> = {}, signal?: AbortSignal): Promise<Response> =>
    h.request(new Request(app + '/repos/1', { method: 'DELETE', headers: { authorization: `Bearer ${token}`, ...headers }, signal }))
  const first = await call()
  assert.equal(first.status, 403)
  const p = (await first.json()) as { code: string; fix: string; challenge: { approval: { id: string; wait_hint?: string } } }
  assert.equal(p.code, 'human_required')
  const approve = async () => {
    const options = await b.must(`/auth/approvals/${p.challenge.approval.id}/begin`, {})
    assert.deepEqual(await b.must(`/auth/approvals/${p.challenge.approval.id}/finish`, b.passkey.get(options as never)), { state: 'approved' })
  }
  return { b, agent, token, call, approve, refusal: p, id: p.challenge.approval.id, runs: () => runs }
}

const retryWith = (id: string, prefer?: string) => ({ 'tensile-approval': id, ...(prefer ? { prefer } : {}) })
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

test('wait: the person approves during the wait, and the route runs once, as the agent', async () => {
  const x = await approvableApp('wait-approve')
  const start = performance.now()
  const held = x.call(retryWith(x.id, 'wait=30'))
  await sleep(1000)
  assert.equal(x.runs(), 0)
  await x.approve()
  const res = await held
  const took = performance.now() - start
  assert.equal(res.status, 200, await res.clone().text())
  assert.deepEqual(await res.json(), { by: x.agent.id })
  assert.equal(x.runs(), 1)
  assert.ok(took < 3000, `the held retry took ${took.toFixed(0)} ms`)
  const again = await x.call(retryWith(x.id, 'wait=30'))
  assert.equal(again.status, 403)
  assert.equal(((await again.json()) as { code: string }).code, 'approval_invalid', 'the approval is spent')
  assert.equal(x.runs(), 1)
  console.log(`# the held retry answered ${took.toFixed(0)} ms after it was sent, with the tap at 1,000 ms`)
})

test('wait: a token revoked during the wait gets 401, the route never runs, and the approval stays unspent', async () => {
  const x = await approvableApp('wait-revoke')
  const held = x.call(retryWith(x.id, 'wait=30'))
  await sleep(300)
  const revoked = await x.b.call('POST', `/auth/agents/${x.agent.id}/revoke`, { body: {} })
  assert.ok(revoked.ok, `revoking the agent answered ${revoked.status} ${await revoked.text()}`)
  await x.approve()
  const res = await held
  assert.equal(res.status, 401)
  assert.equal(x.runs(), 0)
  const view = (await (await x.b.call('GET', `/auth/approvals/${x.id}`)).json()) as { state: string }
  assert.equal(view.state, 'approved', 'the approval is approved and unspent')
})

test('wait: a denial ends the wait within 2 seconds', async () => {
  const x = await approvableApp('wait-deny')
  const held = x.call(retryWith(x.id, 'wait=30'))
  await sleep(300)
  const denied = await x.b.call('POST', `/auth/approvals/${x.id}/deny`, { body: {} })
  const at = performance.now()
  assert.ok(denied.ok, `deny answered ${denied.status}`)
  const res = await held
  const took = performance.now() - at
  assert.equal(res.status, 403)
  assert.equal(((await res.json()) as { code: string }).code, 'approval_denied')
  assert.ok(took < 2000, `the denial ended the wait after ${took.toFixed(0)} ms`)
  assert.equal(x.runs(), 0)
})

test('wait: a wait that runs out answers approval_pending after N seconds, not an outage', async () => {
  // timeoutMs is 1 second, shorter than the 3-second wait: the check's
  // timeout must grow by the wait.
  const x = await approvableApp('wait-runs-out', { approvalWait: 3, timeoutMs: 1000 })
  const start = performance.now()
  const res = await x.call(retryWith(x.id, 'wait=30'))
  const took = performance.now() - start
  assert.equal(res.status, 409, await res.clone().text())
  assert.equal(((await res.json()) as { code: string }).code, 'approval_pending')
  assert.ok(res.headers.get('retry-after'), 'the pending answer carries Retry-After')
  assert.ok(took >= 2900 && took < 6000, `the wait took ${took.toFixed(0)} ms`)
  // The direct call is no outage either.
  const r = await createTensile({ url: api, appKey, warn: () => {}, timeoutMs: 1000 }).check({
    credential: { authorization: `Bearer ${x.token}` }, request: req('DELETE', '/repos/1'), need: { action: 'repo.delete', human: true },
    approval: { id: x.id, action: { kind: 'repo.delete', resource: '1', summary: 'Delete the repository 1' }, wait: 2 },
  })
  assert.equal(!r.allowed && r.problem.code, 'approval_pending')
})

test('wait: an agent that disconnects ends the check, and the approval is untouched', async () => {
  const x = await approvableApp('wait-disconnect')
  const ac = new AbortController()
  const held = x.call(retryWith(x.id, 'wait=30'), ac.signal)
  await sleep(300)
  const at = performance.now()
  ac.abort()
  await Promise.resolve(held).catch(() => undefined)
  assert.ok(performance.now() - at < 1000, 'the adapter returned within 1 second of the disconnect')
  assert.equal(x.runs(), 0)
  // The server's wait ended with the check: after the tap, a retry
  // without a wait runs the route once.
  await x.approve()
  const res = await x.call(retryWith(x.id))
  assert.equal(res.status, 200, await res.clone().text())
  assert.equal(x.runs(), 1)
})

test('wait: the refusal offers only the wait the app keeps', async () => {
  const off = await approvableApp('hint-off', { approvalWait: 0 })
  assert.equal(off.refusal.challenge.approval.wait_hint, undefined)
  assert.ok(!off.refusal.fix.includes('Prefer'), off.refusal.fix)
  assert.ok(off.refusal.fix.includes('Retry-After'), off.refusal.fix)
  // With waiting off, a retry that asks to wait answers at once.
  const start = performance.now()
  const res = await off.call(retryWith(off.id, 'wait=30'))
  assert.equal(((await res.json()) as { code: string }).code, 'approval_pending')
  assert.ok(performance.now() - start < 1000)

  const on = await approvableApp('hint-25', { approvalWait: 25 })
  assert.equal(on.refusal.challenge.approval.wait_hint, 'wait=25')
  assert.ok(on.refusal.fix.includes('Prefer: wait=25.') && on.refusal.fix.includes('up to 25 seconds'), on.refusal.fix)
})

test('wait: an older SDK, which sends no Prefer, gets an immediate answer and a poll hint', async () => {
  const x = await approvableApp('old-sdk')
  const credential = { authorization: `Bearer ${x.token}` }
  const action = { kind: 'repo.delete', resource: '2', summary: 'Delete the repository 2' }
  const need = { action: 'repo.delete', human: true }
  // check without approval.wait sends no Prefer, as an SDK from before it.
  const asked = await auth.check({ credential, request: req('DELETE', '/repos/2'), need, approval: { action } })
  assert.ok(!asked.allowed)
  const ap = asked.problem.challenge?.approval
  assert.ok(ap)
  assert.equal(ap.wait_hint, undefined)
  assert.ok(asked.problem.fix?.includes('Retry-After'), asked.problem.fix)
  const start = performance.now()
  const retry = await auth.check({ credential, request: req('DELETE', '/repos/2'), need, approval: { id: ap.id, action } })
  assert.equal(!retry.allowed && retry.problem.code, 'approval_pending')
  assert.ok(performance.now() - start < 1000)
  assert.ok(retry.headers['Retry-After'], 'Retry-After reaches the app')
})
