// One suite of adapter tests, run for each framework against the mock.

import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'

import type { Action, Need, Principal, Subject, TensileOptions } from '../src/index.ts'
import { createMock, type Mock } from './mock.ts'

/** What a test app needs from its framework adapter. */
export interface Harness {
  /** The app's origin. */
  origin: string
  fetch(path: string, init?: RequestInit): Promise<Response>
  close(): Promise<void>
}

/**
 * Builds the test app for a framework: the proxy, GET /me (authenticate),
 * POST /settings (need), DELETE /repos/:id (approvable), DELETE
 * /quick/:id (approvable with `{ wait: 0 }`), POST /agents (as), and POST
 * /echo-json (a body parser after the proxy).
 */
export type MakeApp = (mock: Mock, options: TensileOptions) => Promise<Harness>

export const settingsNeed: Need = { action: 'settings.edit', human: true, within: 600 }
export const repoNeed: Need = { action: 'repo.delete', human: true }
export const describeRepo = (id: string): Action => ({ kind: 'repo.delete', resource: id, summary: `Delete the repository ${id}` })
export type { Principal, Subject }

/**
 * A fetch whose /v1/check never answers: `started` resolves when a check
 * arrives with a Prefer header, and `abortedWithin(ms)` when its signal
 * aborts, or rejects after ms.
 */
export function hangingCheck() {
  let start!: () => void
  let abort!: () => void
  const started = new Promise<void>(r => { start = r })
  const aborted = new Promise<void>(r => { abort = r })
  const fetch = ((input: string | URL | Request, init?: RequestInit) => {
    if (!String(input).endsWith('/v1/check')) return Promise.resolve(Response.json({ version: '0.1.0', api_versions: ['v1'], preset: 'x' }))
    if (new Headers(init?.headers).get('prefer')) start()
    return new Promise<Response>((_, reject) => {
      init?.signal?.addEventListener('abort', () => { abort(); reject(init.signal!.reason) })
    })
  }) as typeof globalThis.fetch
  const abortedWithin = (ms: number) => Promise.race([
    aborted, new Promise<never>((_, reject) => setTimeout(() => reject(new Error(`the check wasn't aborted within ${ms} ms`)), ms).unref()),
  ])
  return { fetch, started, abortedWithin }
}

export function adapterSuite(name: string, make: MakeApp): void {
  let mock: Mock
  let app: Harness
  let down: Harness

  before(async () => {
    mock = createMock()
    app = await make(mock, { url: 'http://tensile-auth:8080', appKey: 'tsx_test', fetch: mock.fetch, warn: () => {} })
    mock.origins.add(app.origin)
    const dead = createMock()
    down = await make(dead, { url: 'http://127.0.0.1:1', appKey: 'tsx_test', warn: () => {} })
    mock.origins.add(down.origin)
  })
  after(async () => {
    await app.close()
    await down.close()
  })

  const cookieHeader = (token: string) => ({ cookie: `__Host-session=${token}` })
  const same = { origin: '', 'sec-fetch-site': 'same-origin' }
  const json = async (r: Response) => (await r.json()) as Record<string, unknown>

  test(`${name}: authenticate sets the principal, or none when signed out`, async () => {
    assert.deepEqual(await json(await app.fetch('/me')), { principal: null })
    const s = mock.signIn(mock.addUser())
    const body = await json(await app.fetch('/me', { headers: cookieHeader(s.token) }))
    assert.equal((body.principal as Principal).user, s.user)
  })

  test(`${name}: a stale cookie is anonymous and cleared`, async () => {
    const s = mock.signIn(mock.addUser())
    mock.revoke(s.token)
    const res = await app.fetch('/me', { headers: cookieHeader(s.token) })
    assert.equal(res.status, 200)
    assert.deepEqual(await json(res), { principal: null })
    assert.match(res.headers.getSetCookie()[0] ?? '', /^__Host-session=;.*Max-Age=0/)
  })

  test(`${name}: a rotated cookie and the freshness header reach the browser`, async () => {
    const s = mock.signIn(mock.addUser())
    s.rotateDue = true
    const res = await app.fetch('/me', { headers: cookieHeader(s.token) })
    assert.match(res.headers.getSetCookie()[0] ?? '', /^__Host-session=tss_/)
    assert.ok(res.headers.get('tensile-auth-fresh-until'))
  })

  test(`${name}: a bad bearer token is a 401 problem`, async () => {
    const res = await app.fetch('/me', { headers: { authorization: 'Bearer tsa_forged' } })
    assert.equal(res.status, 401)
    assert.equal(res.headers.get('content-type'), 'application/problem+json')
    assert.equal(res.headers.get('www-authenticate'), 'Bearer')
  })

  test(`${name}: a need refuses a stale session with a step-up challenge`, async () => {
    const s = mock.signIn(mock.addUser(), { authenticatedAt: new Date(Date.now() - 3600_000) })
    const res = await app.fetch('/settings', { method: 'POST', headers: { ...cookieHeader(s.token), ...same, origin: app.origin } })
    assert.equal(res.status, 403)
    const p = await json(res)
    assert.equal(p.code, 'step_up_required')
    assert.match(res.headers.get('www-authenticate') ?? '', /insufficient_user_authentication.*max_age=600/)
    const fresh = mock.signIn(mock.addUser())
    const ok = await app.fetch('/settings', { method: 'POST', headers: { ...cookieHeader(fresh.token), ...same, origin: app.origin } })
    assert.equal(ok.status, 200)
  })

  test(`${name}: a need refuses a signed-out request with 401`, async () => {
    const res = await app.fetch('/settings', { method: 'POST' })
    assert.equal(res.status, 401)
  })

  test(`${name}: a cross-site cookie request is refused`, async () => {
    const s = mock.signIn(mock.addUser())
    const res = await app.fetch('/settings', { method: 'POST', headers: { ...cookieHeader(s.token), 'sec-fetch-site': 'cross-site', origin: 'https://evil.example' } })
    assert.equal(res.status, 403)
    assert.equal((await json(res)).code, 'cross_origin')
  })

  test(`${name}: an agent asks its human, then retries with the approval once`, async () => {
    const agent = mock.agentSession(mock.addUser())
    const headers = { authorization: `Bearer ${agent.token}` }
    const first = await app.fetch('/repos/7', { method: 'DELETE', headers })
    assert.equal(first.status, 403)
    const p = (await json(first)) as { code: string; challenge: { approval: { id: string; url: string } } }
    assert.equal(p.code, 'human_required')
    const id = p.challenge.approval.id
    assert.equal(p.challenge.approval.url, `${app.origin}/approve/${id}`)
    const call = mock.calls.at(-1)!.body as { approval: { action: Action } }
    assert.deepEqual(call.approval.action, describeRepo('7'))
    mock.approve(id)
    const second = await app.fetch('/repos/7', { method: 'DELETE', headers: { ...headers, 'tensile-approval': id } })
    assert.equal(second.status, 204)
    const third = await app.fetch('/repos/7', { method: 'DELETE', headers: { ...headers, 'tensile-approval': id } })
    assert.equal(third.status, 403)
  })

  test(`${name}: an approval for one repository doesn't open another`, async () => {
    const agent = mock.agentSession(mock.addUser())
    const headers = { authorization: `Bearer ${agent.token}` }
    const p = (await json(await app.fetch('/repos/7', { method: 'DELETE', headers }))) as { challenge: { approval: { id: string } } }
    mock.approve(p.challenge.approval.id)
    const other = await app.fetch('/repos/8', { method: 'DELETE', headers: { ...headers, 'tensile-approval': p.challenge.approval.id } })
    assert.equal(other.status, 403)
  })

  test(`${name}: an approvable route offers approvalWait, and waits for the smaller of it and the agent's Prefer`, async () => {
    const agent = mock.agentSession(mock.addUser())
    const headers = { authorization: `Bearer ${agent.token}` }
    const prefer = () => mock.calls.at(-1)!.headers.prefer
    const p = (await json(await app.fetch('/repos/9', { method: 'DELETE', headers }))) as { challenge: { approval: { id: string } } }
    assert.equal(prefer(), 'wait=50', 'the creating check offers the default approvalWait')
    const id = p.challenge.approval.id
    for (const [asked, sent] of [['wait=10', 'wait=10'], ['respond-async, wait=600', 'wait=50'], [undefined, undefined], ['wait=abc', undefined]]) {
      const res = await app.fetch('/repos/9', { method: 'DELETE', headers: { ...headers, 'tensile-approval': id, ...(asked ? { prefer: asked } : {}) } })
      assert.equal(res.status, 403)
      assert.equal(prefer(), sent, `the agent's Prefer ${asked}`)
      const body = mock.calls.at(-1)!.body as { approval: Record<string, unknown> }
      assert.equal('wait' in body.approval, false, 'the body never carries wait')
    }
    // A route with { wait: 0 } never asks the server to wait.
    const q = (await json(await app.fetch('/quick/9', { method: 'DELETE', headers }))) as { challenge: { approval: { id: string } } }
    assert.equal(prefer(), undefined)
    await app.fetch('/quick/9', { method: 'DELETE', headers: { ...headers, 'tensile-approval': q.challenge.approval.id, prefer: 'wait=30' } })
    assert.equal(prefer(), undefined)
  })

  test(`${name}: an outage is a 503, never a 401`, async () => {
    const res = await down.fetch('/me', { headers: cookieHeader('tss_x') })
    assert.equal(res.status, 503)
    assert.equal((await json(res)).code, 'unavailable')
    const proxied = await down.fetch('/auth/passkey/sign-in/begin', { method: 'POST' })
    assert.equal(proxied.status, 503)
  })

  test(`${name}: as(request) acts for the person`, async () => {
    const s = mock.signIn(mock.addUser(), { scopes: ['repo:read'] })
    const res = await app.fetch('/agents', { method: 'POST', headers: { ...cookieHeader(s.token), ...same, origin: app.origin } })
    assert.equal(res.status, 201)
    assert.equal(((await json(res)) as { owner: string }).owner, s.user)
    const anon = await app.fetch('/agents', { method: 'POST' })
    assert.equal(anon.status, 401)
  })

  test(`${name}: the proxy serves the browser routes and keeps the app's other routes`, async () => {
    const begin = await app.fetch('/auth/passkey/sign-up/begin', {
      method: 'POST', headers: { 'content-type': 'application/json', ...same, origin: app.origin, cookie: 'theme=dark' }, body: '{"name":"Alice"}',
    })
    assert.equal(begin.status, 200)
    assert.match(begin.headers.getSetCookie()[0] ?? '', /^__Host-pending=/)
    const e = await json(await app.fetch('/auth/echo', { headers: { 'x-forwarded-for': '6.6.6.6', 'tensile-client-ip': '6.6.6.6' } }))
    const seen = e.headers as Record<string, string>
    assert.equal(seen['tensile-app-key'], 'tsx_test')
    assert.ok(seen['tensile-client-ip'] && seen['tensile-client-ip'] !== '6.6.6.6', `client ip ${seen['tensile-client-ip']}`)
    const parsed = await app.fetch('/echo-json', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"a":1}' })
    assert.deepEqual(await json(parsed), { a: 1 })
    assert.equal((await app.fetch('/auth/..%2fv1/meta')).status, 404)
  })
}
