import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'

import {
  answerHook, createTensile, credentialOf, encodeSubject, onServerless, preferWait, ProblemError, requestInfo, sdkVersion, seconds, serverURL, signWebhook,
  TensileError, verifyWebhook, waitSeconds, WebhookError, wireNeed,
} from '../src/index.ts'
import { createMock } from './mock.ts'

const app = 'http://localhost:3000'

function setup(o: { warn?: (m: string) => void } = {}) {
  const mock = createMock()
  const auth = createTensile({ url: 'http://tensile-auth:8080', appKey: 'tsx_test', fetch: mock.fetch, warn: o.warn ?? (() => {}) })
  return { mock, auth }
}

const req = (method = 'GET', path = '/') => ({ method, url: app + path })


test('check allows a signed-in person and returns the principal', async () => {
  const { mock, auth } = setup()
  const s = mock.signIn(mock.addUser())
  const r = await auth.check({ credential: { cookie: s.token }, request: req() })
  assert.equal(r.allowed, true)
  assert.ok(r.allowed && r.principal.user === s.user && r.principal.kind === 'human')
  assert.ok(r.headers['Tensile-Auth-Fresh-Until'])
  const call = mock.calls.at(-1)!
  assert.equal(call.headers['tensile-app-key'], 'tsx_test')
  assert.equal(call.headers['tensile-auth-sdk'], sdkVersion)
})

// The SDK, the browser client, the Go module, and the server image share
// one version, which the release workflow checks against the tag.
test('sdkVersion matches both package.json files', async () => {
  const version = async (path: string) => JSON.parse(await readFile(new URL(path, import.meta.url), 'utf8')).version
  assert.equal(await version('../package.json'), sdkVersion)
  assert.equal(await version('../../client/package.json'), sdkVersion)
})

test('a refusal is data, never an exception', async () => {
  const { mock, auth } = setup()
  const agent = mock.agentSession(mock.addUser())
  const r = await auth.check({
    credential: { authorization: `Bearer ${agent.token}` }, request: req('DELETE', '/repos/7'),
    need: { action: 'repo.delete', human: true },
  })
  assert.equal(r.allowed, false)
  assert.ok(!r.allowed && r.problem.code === 'human_required')
})

test('a revoked session is refused on the next check', async () => {
  const { mock, auth } = setup()
  const s = mock.signIn(mock.addUser())
  assert.equal((await auth.check({ credential: { cookie: s.token }, request: req() })).allowed, true)
  mock.revoke(s.token)
  const r = await auth.check({ credential: { cookie: s.token }, request: req() })
  assert.ok(!r.allowed && r.problem.code === 'unauthenticated')
  assert.match(r.set_cookies[0], /^__Host-session=;/)
})

test('check sends the need in its wire form', async () => {
  const { mock, auth } = setup()
  const s = mock.signIn(mock.addUser(), { assurance: 'multi' })
  await auth.check({ credential: { cookie: s.token }, request: req(), need: { action: 'settings.view', human: true, assurance: 'multi', within: '10m', scopes: ['a'] } })
  assert.deepEqual((mock.calls.at(-1)!.body as Record<string, unknown>).need,
    { action: 'settings.view', human: true, assurance: 'multi', within_seconds: 600, scopes: ['a'] })
})

test('a stale session gets step_up_required with a challenge', async () => {
  const { mock, auth } = setup()
  const s = mock.signIn(mock.addUser(), { authenticatedAt: new Date(Date.now() - 3600_000) })
  const r = await auth.check({ credential: { cookie: s.token }, request: req('POST', '/x'), need: { action: 'x', within: 600 } })
  assert.ok(!r.allowed && r.problem.code === 'step_up_required' && r.problem.challenge?.within_seconds === 600)
})

test('an approval is created for an agent, then redeemed once', async () => {
  const { mock, auth } = setup()
  const agent = mock.agentSession(mock.addUser(), ['repo:admin'])
  const action = { kind: 'repo.delete', resource: '7', summary: 'Delete the repository 7' }
  const need = { action: 'repo.delete', human: true }
  const credential = { authorization: `Bearer ${agent.token}` }
  const first = await auth.check({ credential, request: req('DELETE', '/repos/7'), need, approval: { action } })
  assert.ok(!first.allowed)
  const ap = first.problem.challenge?.approval
  if (!ap) throw new Error('no approval in the challenge')
  assert.ok(ap.id.startsWith('apr_') && ap.url === `${app}/approve/${ap.id}`)
  mock.approve(ap.id)
  const second = await auth.check({ credential, request: req('DELETE', '/repos/7'), need, approval: { id: ap.id, action } })
  assert.equal(second.allowed, true)
  const third = await auth.check({ credential, request: req('DELETE', '/repos/7'), need, approval: { id: ap.id, action } })
  assert.ok(!third.allowed && third.problem.code === 'approval_invalid')
})

test('a bad app key throws, and so does an outage', async () => {
  const mock = createMock()
  const bad = createTensile({ url: 'http://127.0.0.1:1', appKey: 'tsx_wrong', fetch: mock.fetch, warn: () => {} })
  await assert.rejects(bad.check({ credential: { cookie: 'x' }, request: req() }), (e: TensileError) => e.kind === 'app_key')
  const down = createTensile({ url: 'http://127.0.0.1:1', appKey: 'tsx_test', warn: () => {} })
  await assert.rejects(down.check({ credential: { cookie: 'x' }, request: req() }), (e: TensileError) => e.kind === 'outage')
  const failing = createTensile({ url: 'http://127.0.0.1:1', appKey: 'tsx_test', warn: () => {}, fetch: async () => new Response('', { status: 503 }) })
  await assert.rejects(failing.check({ credential: { cookie: 'x' }, request: req() }), (e: TensileError) => e.kind === 'outage' && e.status === 503)
})

test('a call that takes longer than the timeout is an outage', async () => {
  const slow = createTensile({
    url: 'http://127.0.0.1:1', appKey: 'tsx_test', timeoutMs: 20, warn: () => {},
    fetch: (_i, init) => new Promise((_, reject) => init?.signal?.addEventListener('abort', () => reject(init.signal!.reason))),
  })
  // AbortSignal.timeout doesn't keep the event loop alive, and this fetch
  // never settles, so hold the loop open until the abort fires. Without
  // it, Node 22 ends the file with the promise still pending.
  const hold = setInterval(() => {}, 1000)
  try {
    await assert.rejects(slow.check({ credential: { cookie: 'x' }, request: req() }), (e: TensileError) => e.kind === 'outage')
  } finally {
    clearInterval(hold)
  }
})

test('check never retries', async () => {
  let n = 0
  const auth = createTensile({ url: 'http://127.0.0.1:1', appKey: 'tsx_test', warn: () => {}, fetch: async () => { n++; throw new Error('down') } })
  await assert.rejects(auth.check({ credential: { cookie: 'x' }, request: req() }))
  // One check and one meta call.
  assert.equal(n, 2)
})

test('a credential holds exactly one of cookie or authorization', async () => {
  const { auth } = setup()
  await assert.rejects(auth.check({ credential: { cookie: 'a', authorization: 'b' } as never, request: req() }), TypeError)
  await assert.rejects(auth.check({ credential: {} as never, request: req() }), TypeError)
})

test('http:// is refused for public hosts', () => {
  for (const ok of ['https://auth.example.com', 'http://localhost:8080', 'http://127.0.0.1', 'http://[::1]:1', 'http://10.0.0.4',
    'http://172.20.1.1', 'http://192.168.1.2', 'http://tensile-auth:8080', 'http://[fd00::1]', 'http://api.localhost']) {
    assert.doesNotThrow(() => serverURL(ok), ok)
  }
  for (const bad of ['http://auth.example.com', 'http://8.8.8.8', 'http://172.32.0.1', 'ftp://x', 'https://u:p@x.example', 'nope']) {
    assert.throws(() => serverURL(bad), TypeError, bad)
  }
})

test('the meta check warns about an older server', async () => {
  const mock = createMock({ version: '0.0.9' })
  const warnings: string[] = []
  const auth = createTensile({ url: 'http://tensile-auth', appKey: 'tsx_test', fetch: mock.fetch, warn: m => warnings.push(m) })
  const s = mock.signIn(mock.addUser())
  await auth.check({ credential: { cookie: s.token }, request: req() })
  await new Promise(r => setTimeout(r, 10))
  assert.match(warnings[0] ?? '', /older than the SDK/)
  assert.deepEqual(await auth.meta(), { version: '0.0.9', api_versions: ['v1'], preset: 'standard@1' })
})

test('onFirstSeen runs once per user, before check returns', async () => {
  const mock = createMock()
  const seen: string[] = []
  const auth = createTensile({
    url: 'http://tensile-auth', appKey: 'tsx_test', fetch: mock.fetch, warn: () => {},
    onFirstSeen: async p => { await new Promise(r => setTimeout(r, 5)); seen.push(p.user) },
  })
  const user = mock.addUser()
  const a = mock.signIn(user)
  const b = mock.signIn(user)
  await Promise.all([auth.check({ credential: { cookie: a.token }, request: req() }), auth.check({ credential: { cookie: b.token }, request: req() })])
  assert.deepEqual(seen, [user])
})

test('as(subject) creates an agent and delegates a token for the person', async () => {
  const { mock, auth } = setup()
  const s = mock.signIn(mock.addUser(), { scopes: ['repo:read'] })
  const me = auth.as({ cookie: s.token })
  const agent = await me.agents.create({ name: 'Claude Code', scopes: ['repo:read'] })
  assert.equal(agent.owner, s.user)
  const d = await me.agents.delegate(agent.id, { scopes: ['repo:read'], ttl: '1h' })
  assert.match(d.token, /^tsa_/)
  assert.equal(d.agent, agent.id)
  assert.equal((mock.calls.at(-1)!.body as Record<string, unknown>).ttl_seconds, 3600)
  const tree = await me.sessions.tree()
  assert.equal(tree[0].children[0].agent, agent.id)
  assert.equal(mock.calls.at(-1)!.headers['tensile-subject'], encodeSubject({ cookie: s.token }))
})

test('the app key alone acts for nobody', async () => {
  const { mock, auth } = setup()
  mock.signIn(mock.addUser())
  await assert.rejects(auth.as({ cookie: 'tss_forged' }).agents.create({ name: 'x', scopes: [] }),
    (e: ProblemError) => e instanceof ProblemError && e.problem.code === 'unauthenticated')
  const agent = mock.agentSession(mock.addUser())
  await assert.rejects(auth.as({ authorization: `Bearer ${agent.token}` }).agents.create({ name: 'x', scopes: [] }),
    (e: ProblemError) => e.problem.code === 'human_required')
})

test('an agent asks for an approval', async () => {
  const { mock, auth } = setup()
  const agent = mock.agentSession(mock.addUser())
  const ap = await auth.as({ authorization: `Bearer ${agent.token}` }).approvals.request({
    action: { kind: 'deploy', summary: 'Deploy to production' }, need: { action: 'deploy', human: true },
  })
  assert.equal(ap.state, 'pending')
})

test('as(request) reads the credential from a request', async () => {
  const { mock, auth } = setup()
  const s = mock.signIn(mock.addUser())
  const r = new Request(app, { headers: { cookie: `theme=dark; __Host-session=${s.token}` } })
  const agent = await auth.as(r).agents.create({ name: 'x', scopes: [] })
  assert.equal(agent.owner, s.user)
  assert.throws(() => auth.as(new Request(app)), ProblemError)
})

test('users.get returns the summary, or undefined for an unknown ID', async () => {
  const { mock, auth } = setup()
  const user = mock.addUser('Alice', { address: 'a@example.com', verified: true })
  const u = await auth.users.get(user)
  assert.equal(u?.id, user)
  assert.equal(u?.email, 'a@example.com')
  assert.equal(u?.email_verified, true)
  assert.equal(await auth.users.get('usr_nobody'), undefined)
})

test('credentialOf prefers Authorization, keeps DPoP, then reads the cookie', () => {
  const h = (o: Record<string, string>) => ({ headers: new Headers(o) })
  assert.deepEqual(credentialOf(h({ authorization: 'Bearer a', cookie: '__Host-session=c' })), { authorization: 'Bearer a' })
  assert.deepEqual(credentialOf(h({ authorization: 'DPoP a', dpop: 'proof' })), { authorization: 'DPoP a', dpop: 'proof' })
  assert.deepEqual(credentialOf(h({ authorization: 'Bearer a', dpop: 'proof' })), { authorization: 'Bearer a' })
  assert.deepEqual(credentialOf(h({ cookie: 'a=1; __Host-session=tss_x' })), { cookie: 'tss_x' })
  assert.equal(credentialOf(h({ cookie: 'session=tss_x' })), undefined)
})

test('requestInfo carries the headers cross-origin protection reads', () => {
  const r = new Request(app + '/x', { method: 'POST', headers: { origin: 'https://evil.example', 'sec-fetch-site': 'cross-site', 'user-agent': 'UA' } })
  assert.deepEqual(requestInfo(r, '203.0.113.9'), {
    method: 'POST', url: app + '/x', client_ip: '203.0.113.9', user_agent: 'UA', origin: 'https://evil.example', sec_fetch_site: 'cross-site',
  })
})

test('a cross-site cookie request is refused', async () => {
  const { mock, auth } = setup()
  const s = mock.signIn(mock.addUser())
  const r = await auth.check({ credential: { cookie: s.token }, request: { ...req('POST', '/x'), sec_fetch_site: 'cross-site' } })
  assert.ok(!r.allowed && r.problem.code === 'cross_origin')
})

test('durations parse to seconds', () => {
  assert.equal(seconds('10m'), 600)
  assert.equal(seconds('1h30m'), 5400)
  assert.equal(seconds('45s'), 45)
  assert.equal(seconds(2.5), 3)
  for (const bad of ['', '10', '1d', '0s', -1, 0]) assert.throws(() => seconds(bad as never), RangeError, String(bad))
  assert.deepEqual(wireNeed({ action: 'a' }), { action: 'a' })
})

const secret = 'whsec_' + Buffer.from('0123456789abcdef0123456789abcdef').toString('base64')

test('webhooks verify a Standard Webhooks signature', async () => {
  const body = JSON.stringify({ type: 'user.created', user: 'usr_1' })
  const headers = await signWebhook(secret, 'msg_1', new Date(), body)
  const e = await verifyWebhook(new Request(app, { method: 'POST', headers, body }), { secret })
  assert.equal(e.type, 'user.created')
  assert.equal(e.id, 'msg_1')
  const auth = createTensile({ url: 'http://tensile-auth', appKey: 'tsx_test', webhookSecret: ['whsec_' + Buffer.from('x'.repeat(32)).toString('base64'), secret] })
  assert.equal((await auth.webhooks.verify(new Request(app, { method: 'POST', headers, body }))).type, 'user.created')
})

test('webhooks refuse a wrong signature, a changed body, and an old timestamp', async () => {
  const body = '{"type":"user.erased"}'
  const headers = await signWebhook(secret, 'msg_1', new Date(), body)
  const post = (h: Record<string, string>, b = body) => new Request(app, { method: 'POST', headers: h, body: b })
  await assert.rejects(verifyWebhook(post(headers, '{"type":"user.created"}'), { secret }), WebhookError)
  await assert.rejects(verifyWebhook(post({ ...headers, 'webhook-signature': 'v1,AAAA' }), { secret }), WebhookError)
  await assert.rejects(verifyWebhook(post({ ...headers, 'webhook-id': 'msg_2' }), { secret }), WebhookError)
  const old = await signWebhook(secret, 'msg_1', new Date(Date.now() - 301_000), body)
  await assert.rejects(verifyWebhook(post(old), { secret }), /too old/)
  const future = await signWebhook(secret, 'msg_1', new Date(Date.now() + 301_000), body)
  await assert.rejects(verifyWebhook(post(future), { secret }), /too old/)
  const { 'webhook-signature': _, ...unsigned } = headers
  await assert.rejects(verifyWebhook(post(unsigned), { secret }), /missing/)
})

test('a call for a person on a server without the route is no_v1, not a refusal', async () => {
  const bare404 = (async () => new Response('404 page not found', { status: 404, headers: { 'content-type': 'text/plain; charset=utf-8' } })) as typeof globalThis.fetch
  const auth = createTensile({ url: 'http://tensile-auth', appKey: 'tsx_test', fetch: bare404, warn: () => {} })
  for (const call of [() => auth.as({ cookie: 'tss_x' }).sessions.tree(), () => auth.as({ cookie: 'tss_x' }).agents.create({ name: 'a', scopes: [] })]) {
    await assert.rejects(call(), (e: unknown) => e instanceof TensileError && e.kind === 'no_v1')
  }
})

test('a need carries an approval TTL of 1 minute to 24 hours', () => {
  assert.equal(wireNeed({ action: 'a', approvalTtl: '2h' }).approval_ttl_seconds, 7200)
  assert.equal(wireNeed({ action: 'a' }).approval_ttl_seconds, undefined)
  assert.throws(() => wireNeed({ action: 'a', approvalTtl: 30 }), /1 minute to 24 hours/)
  assert.throws(() => wireNeed({ action: 'a', approvalTtl: '25h' }), /1 minute to 24 hours/)
})

test('answerHook signs the answer for the hook\'s own webhook-id, with every secret', async () => {
  const [s1, s2] = ['whsec_' + Buffer.from('a'.repeat(32)).toString('base64'), 'whsec_' + Buffer.from('b'.repeat(32)).toString('base64')]
  const now = new Date('2026-12-01T00:00:00Z')
  const res = await answerHook({ id: 'msg_hook1' }, { allow: true, user_id: 'usr_ada' }, { secret: [s1, s2], now: () => now })
  assert.equal(res.headers.get('webhook-id'), 'msg_hook1')
  assert.equal(res.headers.get('webhook-signature')!.split(' ').length, 2)
  const body = await res.clone().text()
  assert.deepEqual(JSON.parse(body), { allow: true, user_id: 'usr_ada' })
  // It verifies as the server verifies it, with either secret alone.
  for (const secret of [s1, s2]) {
    const echoed = new Request('http://app/', { method: 'POST', headers: Object.fromEntries(res.headers), body })
    const ev = await verifyWebhook(echoed, { secret, now: () => now })
    assert.equal(ev.id, 'msg_hook1')
  }
  // The same answer under another ID doesn't verify.
  const forged = new Request('http://app/', { method: 'POST', headers: { ...Object.fromEntries(res.headers), 'webhook-id': 'msg_other' }, body })
  await assert.rejects(verifyWebhook(forged, { secret: s1, now: () => now }), WebhookError)

  // The client signs with webhookSecret.
  const auth = createTensile({ url: 'http://tensile-auth', appKey: 'tsx_test', webhookSecret: s1 })
  const r2 = await auth.webhooks.answer({ id: 'msg_hook2', timestamp: now, type: 'session_scopes', payload: {} }, { scopes: ['repo:read'] })
  assert.equal(r2.headers.get('webhook-id'), 'msg_hook2')
})

test('approvalWait defaults to 50 on a long-running server and 0 on serverless, and takes 0 to 60 seconds', () => {
  const make = (approvalWait?: number | string) => createTensile({ url: 'http://tensile-auth:8080', appKey: 'tsx_test', warn: () => {}, approvalWait })
  assert.equal(onServerless({}), false, 'the test runs on no serverless platform')
  assert.equal(make().approvalWait, 50)
  assert.equal(make(25).approvalWait, 25)
  assert.equal(make('25s').approvalWait, 25)
  assert.equal(make(0).approvalWait, 0)
  assert.equal(make('0').approvalWait, 0)
  for (const bad of [-1, 61, '2m', Number.NaN, 'soon']) assert.throws(() => make(bad), RangeError, String(bad))
  for (const env of [{ VERCEL: '1' }, { AWS_LAMBDA_FUNCTION_NAME: 'f' }, { NETLIFY: 'true' }, { NEXT_RUNTIME: 'edge' }]) {
    assert.equal(onServerless(env), true, JSON.stringify(env))
  }
  assert.equal(onServerless({ NEXT_RUNTIME: 'nodejs' }), false)
  assert.equal(waitSeconds(60), 60)
})

test('preferWait reads the agent\'s Prefer header with the server\'s rules', () => {
  const cases: [string | null, number][] = [
    [null, 0], ['', 0], ['wait=abc', 0], ['wait=-5', 0], ['wait=0', 0], ['return=minimal', 0], ['wait=1.5', 0],
    ['wait=30', 30], ['Wait = 5', 5], ['wait="10"', 10], ['wait=5;x=y', 5], ['respond-async, wait=600', 60], ['wait=+7', 7],
    ['wait=abc, wait=30', 0],
  ]
  for (const [h, want] of cases) assert.equal(preferWait(h), want, String(h))
})

// waitingFetch answers /v1/check after delayMs and records each check's
// Prefer header and body.
function waitingFetch(delayMs: number) {
  const checks: { prefer: string | null; body: Record<string, unknown> }[] = []
  const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    if (!String(input).endsWith('/v1/check')) return Response.json({ version: '0.1.0', api_versions: ['v1'], preset: 'x' })
    checks.push({ prefer: new Headers(init?.headers).get('prefer'), body: JSON.parse(String(init?.body)) })
    await new Promise<void>((resolve, reject) => {
      const t = setTimeout(resolve, delayMs)
      init?.signal?.addEventListener('abort', () => { clearTimeout(t); reject(init.signal!.reason) })
    })
    return Response.json({ allowed: false, problem: { status: 409, code: 'approval_pending', title: 'Waiting', type: 'x', fix: 'x' }, set_cookies: [], headers: {} })
  }) as typeof globalThis.fetch
  return { fetch, checks }
}

test('a waiting redeem sends Prefer and gets its wait on top of timeoutMs; the body never carries wait', async () => {
  const f = waitingFetch(150)
  const auth = createTensile({ url: 'http://tensile-auth:8080', appKey: 'tsx_test', timeoutMs: 50, warn: () => {}, fetch: f.fetch })
  const action = { kind: 'repo.delete', summary: 'Delete' }
  const credential = { authorization: 'Bearer tsa_x' }
  // The server takes 150 ms, longer than timeoutMs, but within the wait.
  const r = await auth.check({ credential, request: req('DELETE', '/repos/7'), need: { action: 'repo.delete', human: true }, approval: { id: 'apr_1', action, wait: 1 } })
  assert.ok(!r.allowed && r.problem.code === 'approval_pending', 'a waiting redeem that outlasts timeoutMs is no outage')
  assert.equal(f.checks[0].prefer, 'wait=1')
  assert.deepEqual(f.checks[0].body.approval, { id: 'apr_1', action })
  // A creating check offers a wait but holds nothing, so it keeps timeoutMs.
  await assert.rejects(
    auth.check({ credential, request: req('DELETE', '/repos/7'), need: { action: 'repo.delete', human: true }, approval: { action, wait: 25 } }),
    (e: TensileError) => e.kind === 'outage')
  assert.equal(f.checks[1].prefer, 'wait=25')
  assert.deepEqual(f.checks[1].body.approval, { action })
  // Without wait there is no Prefer, and a wait over 60 is cut to 60.
  const quick = waitingFetch(0)
  const a2 = createTensile({ url: 'http://tensile-auth:8080', appKey: 'tsx_test', warn: () => {}, fetch: quick.fetch })
  await a2.check({ credential, request: req(), need: { action: 'a', human: true }, approval: { id: 'apr_1', action } })
  await a2.check({ credential, request: req(), need: { action: 'a', human: true }, approval: { id: 'apr_1', action, wait: 600 } })
  assert.deepEqual(quick.checks.map(c => c.prefer), [null, 'wait=60'])
})

test('an aborted check rejects with the signal\'s reason, never an outage', async () => {
  const f = waitingFetch(10_000)
  const auth = createTensile({ url: 'http://tensile-auth:8080', appKey: 'tsx_test', warn: () => {}, fetch: f.fetch })
  const ac = new AbortController()
  const check = auth.check({ credential: { authorization: 'Bearer tsa_x' }, request: req(), approval: { id: 'apr_1', action: { kind: 'k', summary: 's' }, wait: 30 }, signal: ac.signal })
  setTimeout(() => ac.abort(new Error('gone')), 20)
  await assert.rejects(check, (e: Error) => !(e instanceof TensileError) && e.message === 'gone')
})

test('against an older server that ignores Prefer, a waiting redeem answers at once', async () => {
  const mock = createMock({ olderServer: true })
  const auth = createTensile({ url: 'http://tensile-auth:8080', appKey: 'tsx_test', fetch: mock.fetch, warn: () => {} })
  const agent = mock.agentSession(mock.addUser())
  const action = { kind: 'repo.delete', resource: '7', summary: 'Delete the repository 7' }
  const need = { action: 'repo.delete', human: true }
  const credential = { authorization: `Bearer ${agent.token}` }
  const first = await auth.check({ credential, request: req('DELETE', '/repos/7'), need, approval: { action, wait: 50 } })
  assert.ok(!first.allowed)
  assert.equal(first.problem.challenge?.approval?.wait_hint, 'wait=60', 'the older server offers its own 60 seconds')
  const id = first.problem.challenge!.approval!.id
  const start = performance.now()
  const retry = await auth.check({ credential, request: req('DELETE', '/repos/7'), need, approval: { id, action, wait: 30 } })
  assert.ok(!retry.allowed && retry.problem.code === 'approval_invalid')
  assert.ok(performance.now() - start < 1000)
})
