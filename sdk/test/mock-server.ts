// Serves the mock over HTTP for the example app's end-to-end tests:
//
//   node test/mock-server.ts [port]
//
// Besides the mock's routes, it serves two test-only controls: POST
// /mock/age {seconds} makes every session's last proof that much older,
// so a test can make a session stale, and POST /mock/rotate makes the
// next check of every session rotate its cookie. GET /mock/checks
// returns the `request` of every check so far, newest last.

import { createServer } from 'node:http'

import { createMock, serveNode } from './mock.ts'

const port = Number(process.argv[2] ?? 8787)
const mock = createMock({ origins: ['http://localhost:3000'] })

createServer((req, res) => {
  if (req.method === 'POST' && req.url === '/mock/age') {
    let body = ''
    req.on('data', c => { body += c })
    req.on('end', () => {
      const seconds = Number((JSON.parse(body || '{}') as { seconds?: number }).seconds ?? 3600)
      for (const s of mock.sessions.values()) s.authenticatedAt = new Date(s.authenticatedAt.getTime() - seconds * 1000)
      res.writeHead(204).end()
    })
    return
  }
  if (req.method === 'POST' && req.url === '/mock/rotate') {
    for (const s of mock.sessions.values()) if (s.kind === 'human') s.rotateDue = true
    res.writeHead(204).end()
    return
  }
  if (req.method === 'GET' && req.url === '/mock/checks') {
    const checks = mock.calls.filter(c => c.path === '/v1/check').map(c => (c.body as { request: unknown }).request)
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(checks))
    return
  }
  void serveNode(mock.handle, req, res)
}).listen(port, '127.0.0.1', () => console.log(`mock tensile-auth server on http://127.0.0.1:${port}`))
