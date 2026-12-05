import assert from 'node:assert/strict'
import { test } from 'node:test'

import { createProxy, createTensile, isProxied, maxRequestBody } from '../src/index.ts'
import { createMock } from './mock.ts'

const app = 'http://localhost:3000'

function setup(routes = {}) {
  const mock = createMock()
  const seen: Request[] = []
  const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const r = new Request(input, init)
    seen.push(r.clone())
    return mock.handle(r)
  }) as typeof globalThis.fetch
  const proxy = createProxy({ url: 'http://tensile-auth:8080', appKey: 'tsx_test', fetch, ...routes })
  return { mock, proxy, seen }
}

const echo = async (res: Response) => (await res.json()) as { method: string; url: string; headers: Record<string, string>; body: unknown }

test('the proxy forwards only allowlisted paths', async () => {
  const { proxy, seen } = setup()
  for (const path of ['/v1/check', '/v1/meta', '/admin/v1/users', '/login/oauth/authorize', '/.well-known/openid-configuration',
    '/auth', '/authx/echo', '/auth/..%2fv1/check', '/auth/%2e%2e/v1/check', '/auth/..%5cv1', '/auth//echo', '/']) {
    const res = await proxy(new Request(app + path, { method: 'POST' }))
    assert.equal(res.status, 404, path)
  }
  assert.equal(seen.length, 0, 'nothing reached the server')
  assert.equal((await proxy(new Request(app + '/auth/echo'))).status, 200)
})

test('optional route groups are forwarded only when turned on', () => {
  assert.equal(isProxied('/admin/v1/users'), false)
  assert.equal(isProxied('/admin/v1/users', { admin: true }), true)
  assert.equal(isProxied('/login/oauth/token', { oauth: true }), true)
  assert.equal(isProxied('/login/device/code', { device: true }), true)
  assert.equal(isProxied('/.well-known/jwks.json', { wellKnown: true }), true)
  assert.equal(isProxied('/auth/a/./b'), false)
})

test('the proxy forwards only the library cookies, both ways', async () => {
  const { proxy } = setup()
  const res = await proxy(new Request(app + '/auth/echo', {
    headers: { cookie: 'theme=dark; __Host-session=tss_1; app_session=secret; __Host-pending=p; __Host-other=x' },
  }))
  const e = await echo(res)
  assert.equal(e.headers.cookie, '__Host-session=tss_1; __Host-pending=p')
  assert.deepEqual(res.headers.getSetCookie(), ['__Host-session=echoed; Path=/; Secure; HttpOnly; SameSite=Lax'])
})

test('the proxy keeps Origin and Sec-Fetch-Site and drops other headers', async () => {
  const { proxy } = setup()
  const e = await echo(await proxy(new Request(app + '/auth/echo', {
    method: 'POST',
    headers: {
      origin: app, 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors', 'user-agent': 'UA', 'content-type': 'application/json',
      accept: 'application/json', authorization: 'Bearer tsa_1', dpop: 'proof', 'secure-session-response': 'r', 'sec-secure-session-id': 's',
      'x-forwarded-for': '1.2.3.4', connection: 'keep-alive', 'x-app-secret': 'no', 'accept-language': 'en',
    },
    body: '{"a":1}',
  })))
  for (const k of ['origin', 'sec-fetch-site', 'sec-fetch-mode', 'user-agent', 'content-type', 'accept', 'authorization', 'dpop',
    'secure-session-response', 'sec-secure-session-id']) {
    assert.ok(e.headers[k], k)
  }
  for (const k of ['x-forwarded-for', 'x-app-secret', 'accept-language']) assert.equal(e.headers[k], undefined, k)
  assert.deepEqual(e.body, { a: 1 })
})

test('the proxy adds the app key and client address, and a client cannot set them', async () => {
  const { proxy } = setup()
  const e = await echo(await proxy(new Request(app + '/auth/echo', {
    headers: { 'tensile-app-key': 'tsx_forged', 'tensile-client-ip': '6.6.6.6' },
  }), { clientIp: '203.0.113.9' }))
  assert.equal(e.headers['tensile-app-key'], 'tsx_test')
  assert.equal(e.headers['tensile-client-ip'], '203.0.113.9')
  const e2 = await echo(await proxy(new Request(app + '/auth/echo', { headers: { 'tensile-client-ip': '6.6.6.6' } })))
  assert.equal(e2.headers['tensile-client-ip'], undefined)
})

test('the app key never appears in a response', async () => {
  const { proxy } = setup()
  const res = await proxy(new Request(app + '/auth/echo'))
  assert.equal(res.headers.get('tensile-app-key'), null)
  assert.equal(res.headers.get('x-internal'), null)
  assert.equal(res.headers.get('cache-control'), 'no-store')
  assert.equal(res.headers.get('content-type'), 'application/json')
})

test('the proxy keeps the path and query', async () => {
  const { proxy } = setup()
  const e = await echo(await proxy(new Request(app + '/auth/echo?next=%2Fsettings&a=1')))
  assert.equal(e.url, 'http://tensile-auth:8080/auth/echo?next=%2Fsettings&a=1')
})

test('the proxy returns redirects instead of following them', async () => {
  const { proxy, seen } = setup()
  const res = await proxy(new Request(app + '/auth/redirect'))
  assert.equal(res.status, 302)
  assert.equal(res.headers.get('location'), '/v1/check')
  assert.equal(seen.length, 1)
})

test('the proxy caps request bodies at 1 MiB', async () => {
  const { proxy } = setup()
  const big = new Uint8Array(maxRequestBody + 1)
  const declared = await proxy(new Request(app + '/auth/echo', { method: 'POST', body: big, headers: { 'content-length': String(big.length) } }))
  assert.equal(declared.status, 413)
  const stream = new ReadableStream<Uint8Array>({
    start(c) {
      for (let i = 0; i < 5; i++) c.enqueue(new Uint8Array(300_000))
      c.close()
    },
  })
  const streamed = await proxy(new Request(app + '/auth/echo', { method: 'POST', body: stream, duplex: 'half' } as RequestInit))
  assert.equal(streamed.status, 413)
  const fits = await proxy(new Request(app + '/auth/echo', { method: 'POST', body: JSON.stringify({ x: 'y'.repeat(1000) }) }))
  assert.equal(fits.status, 200)
})

test('an unreachable server is a 503, never a 401', async () => {
  const proxy = createProxy({ url: 'http://127.0.0.1:1', appKey: 'tsx_test' })
  const res = await proxy(new Request(app + '/auth/passkey/sign-in/begin', { method: 'POST' }))
  assert.equal(res.status, 503)
  assert.equal(((await res.json()) as { code: string }).code, 'unavailable')
})

test('a passkey sign-up and a step-up work through the proxy', async () => {
  const { mock, proxy } = setup()
  const post = (path: string, body: unknown, cookie = '') => proxy(new Request(app + path, {
    method: 'POST', body: JSON.stringify(body),
    headers: { 'content-type': 'application/json', origin: app, 'sec-fetch-site': 'same-origin', cookie },
  }))
  const cookieOf = (res: Response) => res.headers.getSetCookie().map(c => c.split(';')[0]).join('; ')
  const credential = (challenge: string, type: string) => ({
    id: 'cred-1', rawId: 'cred-1', type: 'public-key',
    response: { clientDataJSON: Buffer.from(JSON.stringify({ type, challenge, origin: app })).toString('base64url') },
  })

  const begin = await post('/auth/passkey/sign-up/begin', { name: 'Alice' })
  assert.equal(begin.status, 200)
  const opts = (await begin.json()) as { publicKey: { challenge: string; rp: { id: string } } }
  assert.equal(opts.publicKey.rp.id, 'localhost')
  const finish = await post('/auth/passkey/sign-up/finish', credential(opts.publicKey.challenge, 'webauthn.create'), cookieOf(begin))
  assert.equal(finish.status, 200)
  const session = cookieOf(finish)
  assert.match(session, /^__Host-session=tss_/)

  // The session works for /v1/check.
  const auth = createTensile({ url: 'http://tensile-auth:8080', appKey: 'tsx_test', fetch: mock.fetch, warn: () => {} })
  const r = await auth.check({ credential: { cookie: session.split('=')[1] }, request: { method: 'GET', url: app + '/' } })
  assert.equal(r.allowed, true)

  const sb = await post('/auth/passkey/step-up/begin', {}, session)
  const so = (await sb.json()) as { publicKey: { challenge: string } }
  const sf = await post('/auth/passkey/step-up/finish', credential(so.publicKey.challenge, 'webauthn.get'), `${session}; ${cookieOf(sb)}`)
  assert.equal(sf.status, 200)
  assert.ok(sf.headers.get('tensile-auth-fresh-until'))
})

test('a cross-site browser request is refused by the server', async () => {
  const { proxy } = setup()
  const res = await proxy(new Request(app + '/auth/sign-out', { method: 'POST', headers: { 'sec-fetch-site': 'cross-site', origin: 'https://evil.example' } }))
  assert.equal(res.status, 403)
})

test('claims get a longer timeout than the other /auth/ routes', async () => {
  const slow = (async (_input: string | URL | Request, init?: RequestInit) => {
    await new Promise((resolve, reject) => {
      const t = setTimeout(resolve, 80)
      init?.signal?.addEventListener('abort', () => { clearTimeout(t); reject(init.signal!.reason) })
    })
    return new Response('{}', { headers: { 'content-type': 'application/json' } })
  }) as typeof globalThis.fetch
  const proxy = createProxy({ url: 'http://tensile-auth:8080', appKey: 'tsx_test', fetch: slow, timeoutMs: 20, claimTimeoutMs: 500 })
  assert.equal((await proxy(new Request(app + '/auth/session'))).status, 503)
  assert.equal((await proxy(new Request(app + '/auth/claims/abc'))).status, 200)
})
