import assert from 'node:assert/strict'
import { test } from 'node:test'

import { CheckCache, maxCacheTtlMs } from '../src/cache.ts'
import { createTensile, type CheckInput, type Tensile } from '../src/index.ts'
import { createMock } from './mock.ts'

const app = 'http://localhost:3000'

async function until(cond: () => boolean, ms = 3000): Promise<number> {
  const t0 = performance.now()
  while (!cond()) {
    if (performance.now() - t0 > ms) throw new Error('timed out')
    await new Promise(r => setTimeout(r, 1))
  }
  return performance.now() - t0
}

async function setup(cache: boolean | { ttlMs?: number } = true) {
  const mock = createMock()
  const auth = createTensile({ url: 'http://tensile-auth', appKey: 'tsx_test', fetch: mock.fetch, warn: () => {}, cache })
  if (cache) await until(() => auth.cache!.active)
  const checks = () => mock.calls.filter(c => c.path === '/v1/check').length
  return { mock, auth, checks }
}

const get = (cookie: string, more: Partial<CheckInput> = {}): CheckInput => ({ credential: { cookie }, request: { method: 'GET', url: app + '/repos' }, ...more })

async function twice(auth: Tensile, input: CheckInput) {
  return [await auth.check(input), await auth.check(input)]
}

test('the cache is off by default and opens no stream', async () => {
  const { mock, auth, checks } = await setup(false)
  assert.equal(auth.cache, undefined)
  const s = mock.signIn(mock.addUser())
  await twice(auth, get(s.token))
  assert.equal(checks(), 2)
  assert.equal(mock.openStreams, 0)
})

test('ready turns the cache on, and an allowed answer is served from it', async () => {
  const { mock, auth, checks } = await setup()
  try {
    const s = mock.signIn(mock.addUser())
    const [a, b] = await twice(auth, get(s.token))
    assert.ok(a.allowed && b.allowed)
    assert.deepEqual(b, a)
    assert.equal(checks(), 1)
    // Another path on the same origin gets the same answer.
    await auth.check({ ...get(s.token), request: { method: 'GET', url: app + '/other' } })
    assert.equal(checks(), 1)
  } finally {
    auth.close()
  }
})

test('a refusal is never cached', async () => {
  const { mock, auth, checks } = await setup()
  try {
    const s = mock.signIn(mock.addUser())
    const [a, b] = await twice(auth, get(s.token, { need: { action: 'repo.admin', scopes: ['repo:admin'] } }))
    assert.equal(a.allowed, false)
    assert.equal(b.allowed, false)
    assert.equal(checks(), 2)
    assert.equal(auth.cache!.size, 0)
  } finally {
    auth.close()
  }
})

test('DPoP requests, approvals, and freshness or assurance needs skip the cache', async () => {
  const { mock, auth, checks } = await setup()
  try {
    const s = mock.signIn(mock.addUser())
    const agent = mock.agentSession(mock.addUser())
    const cases: CheckInput[] = [
      { credential: { authorization: `DPoP ${agent.token}`, dpop: 'proof' }, request: { method: 'GET', url: app + '/' } },
      { credential: { authorization: `Bearer ${agent.token}` }, request: { method: 'GET', url: app + '/' }, need: { action: 'a' }, approval: { action: { kind: 'a', summary: 'A' } } },
      get(s.token, { need: { action: 'security.view', human: true, within: '10m' } }),
      get(s.token, { need: { action: 'billing', assurance: 'single' } }),
    ]
    for (const input of cases) {
      const before = checks()
      await twice(auth, input)
      assert.equal(checks() - before, 2, JSON.stringify(input))
    }
    assert.equal(auth.cache!.size, 0)
  } finally {
    auth.close()
  }
})

test('the key covers the need, the method, the browser headers, and the credential', async () => {
  const { mock, auth, checks } = await setup()
  try {
    const s = mock.signIn(mock.addUser(), { scopes: ['repo:read'] })
    const other = mock.signIn(mock.addUser())
    const inputs: CheckInput[] = [
      get(s.token),
      get(s.token, { need: { action: 'repo.read', scopes: ['repo:read'] } }),
      { ...get(s.token), request: { method: 'POST', url: app + '/repos', origin: app, sec_fetch_site: 'same-origin' } },
      { ...get(s.token), request: { method: 'POST', url: app + '/repos', origin: 'https://evil.example', sec_fetch_site: 'cross-site' } },
      get(other.token),
    ]
    for (const input of inputs) await auth.check(input)
    assert.equal(checks(), inputs.length, 'each is its own entry')
    const cross = await auth.check(inputs[3])
    assert.equal(cross.allowed, false, 'a cross-site POST never reuses a same-site answer')
  } finally {
    auth.close()
  }
})

test('invalidate clears the cache, so a revocation refuses the next request', async () => {
  const { mock, auth, checks } = await setup()
  try {
    const s = mock.signIn(mock.addUser())
    await twice(auth, get(s.token))
    assert.equal(auth.cache!.size, 1)
    mock.revoke(s.token)
    const ms = await until(() => auth.cache!.size === 0)
    assert.ok(ms < 100, `the revocation took ${ms} ms to reach the cache`)
    const r = await auth.check(get(s.token))
    assert.equal(r.allowed, false)
    assert.equal(checks(), 2)
  } finally {
    auth.close()
  }
})

test('a dropped stream turns the cache off until the next ready', async () => {
  const { mock, auth, checks } = await setup()
  try {
    const s = mock.signIn(mock.addUser())
    await twice(auth, get(s.token))
    mock.dropStreams(false)
    await until(() => !auth.cache!.active)
    assert.equal(auth.cache!.size, 0)
    // A change the stream can't report: the cache must not hide it.
    mock.revokeQuietly(s.token)
    const r = await auth.check(get(s.token))
    assert.equal(r.allowed, false)
    const t = mock.signIn(mock.addUser())
    await twice(auth, get(t.token))
    assert.equal(auth.cache!.size, 0, 'nothing is held while the stream is down')
    // The stream comes back: ready turns the cache on again.
    mock.dropStreams(true)
    await until(() => auth.cache!.active, 5000)
    const before = checks()
    await twice(auth, get(t.token))
    assert.equal(checks() - before, 1)
  } finally {
    auth.close()
  }
})

test('an answer expires after ttlMs', async () => {
  const { mock, auth, checks } = await setup({ ttlMs: 30 })
  try {
    const s = mock.signIn(mock.addUser())
    await twice(auth, get(s.token))
    assert.equal(checks(), 1)
    await new Promise(r => setTimeout(r, 40))
    await auth.check(get(s.token))
    assert.equal(checks(), 2)
  } finally {
    auth.close()
  }
})

test('an answer that rotates a cookie is never cached', async () => {
  const { mock, auth, checks } = await setup()
  try {
    const s = mock.signIn(mock.addUser(), { rotateDue: true })
    const r = await auth.check(get(s.token))
    assert.ok(r.allowed && r.set_cookies.length)
    assert.equal(auth.cache!.size, 0)
    assert.equal(checks(), 1)
  } finally {
    auth.close()
  }
})

test('close stops the stream and turns the cache off', async () => {
  const { mock, auth } = await setup()
  auth.close()
  assert.equal(auth.cache!.active, false)
  await until(() => mock.openStreams === 0)
})

test('the cache holds an answer at most 30 seconds, and never past the session', () => {
  const real = Date.now
  let now = 1_000_000
  Date.now = () => now
  try {
    const c = new CheckCache({ ttlMs: 60_000 })
    c.activate()
    const allowed = (expires: number) => ({
      allowed: true as const, set_cookies: [], headers: {},
      principal: {
        user: 'u', session: 's', kind: 'human' as const, agent: null, scopes: [], assurance: 'single' as const, methods: [],
        authenticated_at: new Date(now).toISOString(), expires_at: new Date(expires).toISOString(),
      },
    })
    c.set('a', allowed(now + 3_600_000), c.generation)
    c.set('b', allowed(now + 5_000), c.generation)
    now += maxCacheTtlMs - 1
    assert.ok(c.get('a'))
    assert.equal(c.get('b'), undefined, 'the session expired first')
    now += 2
    assert.equal(c.get('a'), undefined)
    // An answer fetched before an invalidation is dropped.
    const g = c.generation
    c.bump()
    c.set('c', allowed(now + 3_600_000), g)
    assert.equal(c.size, 0)
  } finally {
    Date.now = real
  }
})

test('a stream that stays silent counts as dropped', async () => {
  const { CheckCache: Cache, watchEvents } = await import('../src/cache.ts')
  const cache = new Cache()
  // A server that sends ready, then nothing: no keep-alive, no end.
  const silent = (async () => new Response(new ReadableStream<Uint8Array>({
    start(c) { c.enqueue(new TextEncoder().encode('event: ready\ndata: {}\n\n')) },
  }), { headers: { 'content-type': 'text/event-stream' } })) as typeof globalThis.fetch
  const stop = watchEvents({ url: new URL('http://tensile-auth/v1/events/stream'), headers: {}, fetch: silent, cache, warn: () => {}, idleMs: 50 })
  try {
    await until(() => cache.active)
    await until(() => !cache.active, 1000)
  } finally {
    stop()
  }
})
