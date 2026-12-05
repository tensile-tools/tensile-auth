import assert from 'node:assert/strict'
import { test } from 'node:test'

import { Hono } from 'hono'

import { tensile, type TensileEnv } from '../src/hono.ts'
import { ProblemError } from '../src/index.ts'
import { adapterSuite, describeRepo, hangingCheck, repoNeed, settingsNeed } from './adapters.ts'

adapterSuite('hono', async (_mock, options) => {
  // app.request has no socket, so the test supplies the client's address.
  const auth = tensile({ ...options, clientIp: () => '203.0.113.9' })
  const app = new Hono<TensileEnv>()
  app.all('/auth/*', auth.proxy())
  app.get('/me', auth.authenticate(), c => c.json({ principal: c.get('principal') ?? null }))
  app.post('/settings', auth.need(settingsNeed), c => c.json({ ok: true }))
  app.delete('/repos/:id', auth.approvable(repoNeed, c => describeRepo(c.req.param('id') ?? '')), c => c.body(null, 204))
  app.delete('/quick/:id', auth.approvable(repoNeed, c => describeRepo(c.req.param('id') ?? ''), { wait: '0s' }), c => c.body(null, 204))
  app.post('/agents', async c => {
    try {
      return c.json(await auth.as(c).agents.create({ name: 'Claude Code', scopes: ['repo:read'] }), 201)
    } catch (err) {
      if (err instanceof ProblemError) return err.toResponse()
      throw err
    }
  })
  app.post('/echo-json', async c => c.json(await c.req.json()))
  const origin = 'http://localhost:3000'
  return {
    origin,
    fetch: async (path, init) => app.request(origin + path, init),
    close: async () => {},
  }
})

test('hono: an agent that disconnects aborts the waiting check', async () => {
  const seen = hangingCheck()
  const auth = tensile({ url: 'http://tensile-auth:8080', appKey: 'tsx_test', warn: () => {}, fetch: seen.fetch, clientIp: () => '203.0.113.9' })
  const app = new Hono<TensileEnv>()
  let runs = 0
  app.delete('/repos/:id', auth.approvable(repoNeed, c => describeRepo(c.req.param('id') ?? '')), c => { runs++; return c.body(null, 204) })
  const ac = new AbortController()
  const call = app.request(new Request('http://localhost:3000/repos/7', {
    method: 'DELETE', signal: ac.signal, headers: { authorization: 'Bearer tsa_x', 'tensile-approval': 'apr_x', prefer: 'wait=30' },
  }))
  await seen.started
  ac.abort()
  await seen.abortedWithin(2000)
  const res = await call
  assert.equal(runs, 0)
  assert.equal(res.status, 503)
})
