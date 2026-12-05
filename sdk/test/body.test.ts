import assert from 'node:assert/strict'
import { test } from 'node:test'

import { BodyTooLargeError, createProxy, createTensile, maxBody, readBytes, signWebhook, verifyWebhook, WebhookError } from '../src/index.ts'

const app = 'http://localhost:3000'
const secret = 'whsec_' + Buffer.from('0123456789abcdef0123456789abcdef').toString('base64')

/** A chunked body without a length that records whether its reader was cancelled and how much was pulled. */
function endless(chunk = 64 * 1024) {
  const state = { cancelled: false, pulled: 0 }
  const stream = new ReadableStream<Uint8Array>({
    pull(c) {
      state.pulled += chunk
      c.enqueue(new Uint8Array(chunk).fill(0x61))
    },
    cancel() {
      state.cancelled = true
    },
  })
  return { stream, state }
}

const post = (body: BodyInit | null, headers: Record<string, string> = {}) =>
  new Request(app, { method: 'POST', body, headers, duplex: 'half' } as RequestInit)

test('readBytes refuses a Content-Length over the limit before reading', async () => {
  const { stream, state } = endless()
  const r = post(stream, { 'content-length': String(maxBody + 1) })
  await assert.rejects(readBytes(r), BodyTooLargeError)
  assert.equal(state.pulled <= 64 * 1024, true, 'read at most what the stream queued on its own')
})

test('readBytes cancels a chunked body as soon as it passes the limit', async () => {
  const { stream, state } = endless()
  await assert.rejects(readBytes(post(stream)), BodyTooLargeError)
  assert.equal(state.cancelled, true)
  assert.ok(state.pulled < maxBody + 3 * 64 * 1024, `pulled ${state.pulled} bytes`)
})

test('readBytes counts bytes, not characters', async () => {
  // 'é' is two bytes in UTF-8 but one UTF-16 code unit.
  const text = 'é'.repeat(maxBody / 2 + 1)
  await assert.rejects(readBytes(post(text)), BodyTooLargeError)
  assert.equal((await readBytes(post('é'.repeat(maxBody / 2)))).byteLength, maxBody)
})

test('a webhook with a Content-Length over the limit is refused at once', async () => {
  const { stream, state } = endless()
  const headers = await signWebhook(secret, 'msg_1', new Date(), '{}')
  await assert.rejects(verifyWebhook(post(stream, { ...headers, 'content-length': String(maxBody + 1) }), { secret }), /larger than 1 MiB/)
  assert.equal(state.pulled <= 64 * 1024, true)
})

test('a chunked webhook past the limit is refused and its reader cancelled', async () => {
  const { stream, state } = endless()
  const headers = await signWebhook(secret, 'msg_1', new Date(), '{}')
  await assert.rejects(verifyWebhook(post(stream, headers), { secret }), (e: Error) => e instanceof WebhookError && /1 MiB/.test(e.message))
  assert.equal(state.cancelled, true)
})

test('a webhook exactly at the limit passes', async () => {
  const pad = maxBody - '{"type":"user.created","pad":""}'.length
  const body = JSON.stringify({ type: 'user.created', pad: 'x'.repeat(pad) })
  assert.equal(new TextEncoder().encode(body).byteLength, maxBody)
  const headers = await signWebhook(secret, 'msg_1', new Date(), body)
  assert.equal((await verifyWebhook(post(body, headers), { secret })).type, 'user.created')
  const over = body.replace('"pad":"', '"pad":"x')
  const h2 = await signWebhook(secret, 'msg_1', new Date(), over)
  await assert.rejects(verifyWebhook(post(over, h2), { secret }), /1 MiB/)
})

test('a webhook signed over multi-byte text verifies on its bytes', async () => {
  const body = JSON.stringify({ type: 'user.created', name: 'Zoë 名前' })
  const headers = await signWebhook(secret, 'msg_1', new Date(), body)
  assert.equal((await verifyWebhook(post(body, headers), { secret })).payload.name, 'Zoë 名前')
})

test('check treats an answer over the limit as an outage and cancels it', async () => {
  const { stream, state } = endless()
  const auth = createTensile({
    url: 'http://tensile-auth', appKey: 'tsx_test', warn: () => {},
    fetch: async i => String(i).endsWith('/v1/meta') ? new Response('{}', { status: 503 }) : new Response(stream, { status: 200, headers: { 'content-type': 'application/json' } }),
  })
  await assert.rejects(auth.check({ credential: { cookie: 'x' }, request: { method: 'GET', url: app } }),
    (e: Error & { kind?: string }) => e.kind === 'outage' && /larger than 1 MiB/.test(e.message))
  assert.equal(state.cancelled, true)
})

test('a problem over the limit becomes a generic problem, not a buffered one', async () => {
  const { stream, state } = endless()
  const auth = createTensile({
    url: 'http://tensile-auth', appKey: 'tsx_test', warn: () => {},
    fetch: async i => String(i).endsWith('/v1/meta') ? new Response('{}', { status: 503 }) : new Response(stream, { status: 403, headers: { 'content-type': 'application/problem+json' } }),
  })
  await assert.rejects(auth.as({ cookie: 'x' }).agents.create({ name: 'a', scopes: [] }), (e: Error & { problem?: { code: string } }) => e.problem?.code === 'http_403')
  assert.equal(state.cancelled, true)
})

test('the proxy cancels an upload as soon as it passes the limit', async () => {
  const { stream, state } = endless()
  const proxy = createProxy({
    url: 'http://tensile-auth', appKey: 'tsx_test',
    // A server that reads the whole upload, as a real one would.
    fetch: async (_i, init) => {
      const r = new Request('http://tensile-auth/auth/x', init)
      await r.arrayBuffer()
      return new Response('{}')
    },
  })
  const res = await proxy(new Request(app + '/auth/x', { method: 'POST', body: stream, duplex: 'half' } as RequestInit))
  assert.equal(res.status, 413)
  assert.equal(state.cancelled, true)
})
