import express from 'express'
import type { AddressInfo } from 'node:net'

import assert from 'node:assert/strict'
import { test } from 'node:test'

import { tensile } from '../src/express.ts'
import { adapterSuite, describeRepo, hangingCheck, repoNeed, settingsNeed } from './adapters.ts'

adapterSuite('express', async (_mock, options) => {
  const auth = tensile(options)
  const app = express()
  app.use(auth.proxy())
  app.use(express.json())
  app.get('/me', auth.authenticate(), (req, res) => { res.json({ principal: req.principal ?? null }) })
  app.post('/settings', auth.need(settingsNeed), (_req, res) => { res.json({ ok: true }) })
  app.delete('/repos/:id', auth.approvable(repoNeed, req => describeRepo(String(req.params.id))), (_req, res) => { res.sendStatus(204) })
  app.delete('/quick/:id', auth.approvable(repoNeed, req => describeRepo(String(req.params.id)), { wait: 0 }), (_req, res) => { res.sendStatus(204) })
  app.post('/agents', async (req, res, next) => {
    try {
      res.status(201).json(await auth.as(req).agents.create({ name: 'Claude Code', scopes: ['repo:read'] }))
    } catch (err) {
      const p = (err as { problem?: { status: number } }).problem
      if (p) return void res.status(p.status).type('application/problem+json').json(p)
      next(err)
    }
  })
  app.post('/echo-json', (req, res) => { res.json(req.body) })
  const server = app.listen(0, '127.0.0.1')
  await new Promise(r => server.once('listening', r))
  // Express builds the request URL from Host, which fetch sets to the listen address.
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    origin,
    fetch: (path, init) => fetch(origin + path, { redirect: 'manual', ...init }),
    close: () => new Promise(r => { server.closeAllConnections(); server.close(() => r()) }),
  }
})

test('express: an agent that disconnects aborts the waiting check', async () => {
  const seen = hangingCheck()
  const auth = tensile({ url: 'http://tensile-auth:8080', appKey: 'tsx_test', warn: () => {}, fetch: seen.fetch })
  const app = express()
  let runs = 0
  app.delete('/repos/:id', auth.approvable(repoNeed, req => describeRepo(String(req.params.id))), (_req, res) => { runs++; res.sendStatus(204) })
  const server = app.listen(0, '127.0.0.1')
  await new Promise(r => server.once('listening', r))
  try {
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/repos/7`
    const ac = new AbortController()
    const call = fetch(url, { method: 'DELETE', signal: ac.signal, headers: { authorization: 'Bearer tsa_x', 'tensile-approval': 'apr_x', prefer: 'wait=30' } })
    await seen.started
    ac.abort()
    await assert.rejects(call)
    await seen.abortedWithin(2000)
    assert.equal(runs, 0)
  } finally {
    server.closeAllConnections()
    await new Promise(r => server.close(r))
  }
})
