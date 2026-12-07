import assert from 'node:assert/strict'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'

import express from 'express'
import { Hono } from 'hono'

import { tensile as expressAdapter, type ExpressOptions } from '../src/express.ts'
import { tensile as honoAdapter, type HonoOptions, type TensileEnv } from '../src/hono.ts'
import { clientIpReader, ipOrUndefined, requestInfo, type ClientIpOptions } from '../src/index.ts'
import { createMock, type Mock } from './mock.ts'

const forged = { 'x-forwarded-for': '6.6.6.6, 7.7.7.7', 'x-real-ip': '8.8.8.8' }
const read = (o: ClientIpOptions, headers: Record<string, string>, peer?: string) =>
  clientIpReader(o)(new Headers(headers), peer === undefined ? undefined : { address: peer })

test('without trustProxy, forwarded headers are ignored', () => {
  assert.equal(read({}, forged), undefined)
  assert.equal(read({ trustProxy: false }, forged), undefined)
  assert.equal(read({}, forged, '203.0.113.9'), '203.0.113.9')
  assert.equal(read({ trustedProxies: ['0.0.0.0/0'] }, forged, '203.0.113.9'), '203.0.113.9')
})

test('hops counts X-Forwarded-For entries from the right', () => {
  const xff = { 'x-forwarded-for': '1.1.1.1, 2.2.2.2, 3.3.3.3' }
  assert.equal(read({ trustProxy: true }, xff), '3.3.3.3')
  assert.equal(read({ trustProxy: 2 }, xff), '2.2.2.2')
  assert.equal(read({ trustProxy: { header: 'x-forwarded-for', hops: 3 } }, xff), '1.1.1.1')
  // Fewer entries than hops: the leftmost entry read, as authhttp returns.
  assert.equal(read({ trustProxy: 5 }, xff), '1.1.1.1')
})

test('with trusted proxies, the X-Forwarded-For walk stops at the first entry outside them', () => {
  const xff = { 'x-forwarded-for': '1.1.1.1, 2.2.2.2, 10.0.0.7' }
  const o = { trustProxy: 3, trustedProxies: ['10.0.0.0/8'] }
  assert.equal(read(o, xff, '10.0.0.1'), '2.2.2.2')
})

test('an X-Forwarded-For entry that is not an address stops the walk', () => {
  assert.equal(read({ trustProxy: 1 }, { 'x-forwarded-for': '1.2.3.4, unknown' }), undefined)
  assert.equal(read({ trustProxy: 2 }, { 'x-forwarded-for': 'unknown, 1.2.3.4' }), '1.2.3.4')
  assert.equal(read({ trustProxy: 1 }, { 'x-forwarded-for': '999.1.1.1' }), undefined)
})

test('the header named is the only one read', () => {
  const xri = { trustProxy: { header: 'x-real-ip' } } as const
  // A client-sent X-Forwarded-For never overrides X-Real-IP.
  assert.equal(read(xri, forged), '8.8.8.8')
  assert.equal(read(xri, { 'x-forwarded-for': '6.6.6.6' }), undefined)
  // And X-Real-IP is never a fallback for X-Forwarded-For.
  assert.equal(read({ trustProxy: true }, { 'x-real-ip': '8.8.8.8' }), undefined)
  const behind = { ...xri, trustedProxies: ['10.0.0.0/8'] }
  assert.equal(read(behind, forged, '10.0.0.1'), '8.8.8.8')
  assert.equal(read(behind, { 'x-forwarded-for': '6.6.6.6' }, '10.0.0.1'), '10.0.0.1')
})

test('forwarded headers are read only when the socket address is in trustedProxies', () => {
  const o = { trustProxy: true, trustedProxies: ['10.0.0.0/8', '192.168.1.0/24'] }
  assert.equal(read(o, forged, '10.1.2.3'), '7.7.7.7')
  assert.equal(read(o, forged, '192.168.1.200'), '7.7.7.7')
  assert.equal(read(o, forged, '192.168.2.1'), '192.168.2.1')
  assert.equal(read(o, forged, '203.0.113.9'), '203.0.113.9')
  assert.equal(read(o, forged, '::ffff:10.1.2.3'), '7.7.7.7', 'IPv4-mapped socket address')
  // trustProxy without trustedProxies reads nothing where a socket exists.
  assert.equal(read({ trustProxy: true }, forged, '10.1.2.3'), '10.1.2.3')
  assert.equal(read({ trustProxy: true, trustedProxies: ['10.0.0.0/8'] }, forged, ''), undefined)
})

test('IPv6 CIDRs work', () => {
  const o = { trustProxy: true, trustedProxies: ['fd00::/8', '2001:db8:1::/48', '::1/128'] }
  assert.equal(read(o, forged, 'fd12:3456::1'), '7.7.7.7')
  assert.equal(read(o, forged, '2001:db8:1:ffff::5'), '7.7.7.7')
  assert.equal(read(o, forged, '::1'), '7.7.7.7')
  assert.equal(read(o, forged, '2001:db8:2::5'), '2001:db8:2::5')
  assert.equal(read(o, forged, 'fe80::1'), 'fe80::1')
  assert.equal(read({ trustProxy: true }, { 'x-forwarded-for': '2001:db8::1, [2001:db8::2]' }), '2001:db8::2')
})

test('a malformed configuration throws', () => {
  assert.throws(() => clientIpReader({ trustProxy: 0 }), /hops/)
  assert.throws(() => clientIpReader({ trustProxy: { header: 'x-forwarded-for', hops: 1.5 } }), /hops/)
  assert.throws(() => clientIpReader({ trustProxy: { header: 'forwarded' } as never }), /unknown header/)
  for (const bad of ['10.0.0.0/33', 'fd00::/129', '10.0.0/8', 'proxy', '10.0.0.0/8/1'])
    assert.throws(() => clientIpReader({ trustedProxies: [bad] }), /not a CIDR/, bad)
})

test('ipOrUndefined accepts IPv4 and IPv6 only', () => {
  assert.equal(ipOrUndefined('::ffff:127.0.0.1'), '::ffff:127.0.0.1')
  assert.equal(ipOrUndefined('[2001:db8::1]'), '2001:db8::1')
  for (const bad of ['1:2:3:4:5:6:7:8:9', '1::2::3', ':::', 'g::1', '1.2.3']) assert.equal(ipOrUndefined(bad), undefined, bad)
})

test('requestInfo never reads forwarded headers', () => {
  const info = requestInfo(new Request('http://localhost:3000/', { headers: forged }))
  assert.equal(info.client_ip, undefined)
})

const lastCheckIp = (mock: Mock) => (mock.calls.filter(c => c.path === '/v1/check').at(-1)!.body as { request: { client_ip?: string } }).request.client_ip
const echoIp = async (r: Response) => ((await r.json()) as { headers: Record<string, string> }).headers['tensile-client-ip']

async function expressApp(o: Pick<ExpressOptions, 'trustProxy' | 'trustedProxies'> = {}) {
  const mock = createMock()
  const auth = expressAdapter({ url: 'http://tensile-auth', appKey: 'tsx_test', fetch: mock.fetch, warn: () => {}, ...o })
  const app = express()
  app.use(auth.proxy())
  app.get('/me', auth.authenticate(), (req, res) => { res.json({ user: req.principal?.user ?? null }) })
  const server = app.listen(0, '127.0.0.1')
  await new Promise(r => server.once('listening', r))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  mock.origins.add(origin)
  const s = mock.signIn(mock.addUser())
  const get = (path: string) => fetch(origin + path, { headers: { ...forged, cookie: `__Host-session=${s.token}` } })
  return { mock, get, close: () => new Promise<void>(r => { server.closeAllConnections(); server.close(() => r()) }) }
}

test('express: the socket address is used unless it is a trusted proxy', async () => {
  for (const [o, want] of [
    [{}, '127.0.0.1'],
    [{ trustProxy: true }, '127.0.0.1'],
    [{ trustProxy: true, trustedProxies: ['10.0.0.0/8'] }, '127.0.0.1'],
    [{ trustProxy: true, trustedProxies: ['127.0.0.0/8'] }, '7.7.7.7'],
    // 7.7.7.7 isn't a trusted proxy, so the walk stops there, as in authhttp.
    [{ trustProxy: 2, trustedProxies: ['127.0.0.1/32'] }, '7.7.7.7'],
    [{ trustProxy: 2, trustedProxies: ['127.0.0.1/32', '7.7.7.0/24'] }, '6.6.6.6'],
    [{ trustProxy: { header: 'x-real-ip' }, trustedProxies: ['127.0.0.1/32'] }, '8.8.8.8'],
  ] as const) {
    const a = await expressApp(o)
    try {
      assert.equal((await a.get('/me')).status, 200)
      assert.equal(lastCheckIp(a.mock), want, JSON.stringify(o))
      assert.equal(await echoIp(await a.get('/auth/echo')), want, JSON.stringify(o))
    } finally {
      await a.close()
    }
  }
})

function honoApp(o: Pick<HonoOptions, 'trustProxy' | 'trustedProxies'>, socket?: string | object) {
  const mock = createMock()
  const auth = honoAdapter({ url: 'http://tensile-auth', appKey: 'tsx_test', fetch: mock.fetch, warn: () => {}, ...o })
  const app = new Hono<TensileEnv>()
  app.all('/auth/*', auth.proxy())
  app.get('/me', auth.authenticate(), c => c.json({ user: c.get('principal')?.user ?? null }))
  const s = mock.signIn(mock.addUser())
  const env = socket === undefined ? undefined : typeof socket === 'string' ? { incoming: { socket: { remoteAddress: socket } } } : socket
  const get = (path: string) => app.request('http://localhost:3000' + path, { headers: { ...forged, cookie: `__Host-session=${s.token}` } }, env)
  return { mock, get }
}

test('hono: on Node, the socket address is used unless it is a trusted proxy', async () => {
  for (const [o, want] of [
    [{}, '10.0.0.5'],
    [{ trustProxy: true }, '10.0.0.5'],
    [{ trustProxy: true, trustedProxies: ['192.168.0.0/16'] }, '10.0.0.5'],
    [{ trustProxy: true, trustedProxies: ['10.0.0.0/8'] }, '7.7.7.7'],
    [{ trustProxy: { header: 'x-real-ip' }, trustedProxies: ['10.0.0.0/8'] }, '8.8.8.8'],
  ] as const) {
    const a = honoApp(o, '10.0.0.5')
    assert.equal((await a.get('/me')).status, 200)
    assert.equal(lastCheckIp(a.mock), want, JSON.stringify(o))
    assert.equal(await echoIp(await a.get('/auth/echo')), want, JSON.stringify(o))
  }
})

test('hono: on Bun and Deno, the peer address is used', async () => {
  for (const [name, env] of [
    // Bun.serve passes the server, whose requestIP names the peer.
    ['bun', { requestIP: () => ({ address: '10.0.0.6' }) }],
    // Deno.serve and deno serve pass ServeHandlerInfo.
    ['deno', { remoteAddr: { transport: 'tcp', hostname: '10.0.0.6', port: 51234 } }],
  ] as const) {
    const a = honoApp({}, env)
    assert.equal((await a.get('/me')).status, 200)
    assert.equal(lastCheckIp(a.mock), '10.0.0.6', name)
    assert.equal(await echoIp(await a.get('/auth/echo')), '10.0.0.6', name)
  }
})

test('hono: without a socket, the header is read only with trustProxy', async () => {
  for (const [o, want] of [[{}, undefined], [{ trustProxy: true }, '7.7.7.7'], [{ trustProxy: { header: 'x-real-ip' } }, '8.8.8.8']] as const) {
    const a = honoApp(o)
    await a.get('/me')
    assert.equal(lastCheckIp(a.mock), want, JSON.stringify(o))
    assert.equal(await echoIp(await a.get('/auth/echo')), want, JSON.stringify(o))
  }
})
