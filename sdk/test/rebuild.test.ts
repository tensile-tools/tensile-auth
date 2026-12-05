import assert from 'node:assert/strict'
import { test } from 'node:test'

import { decide } from '../src/adapt.ts'
import { createTensile, requestInfo } from '../src/index.ts'
import { attestMethod, methodHeader, methodOf, pathHeader, rebuildRequest } from '../src/rebuild.ts'
import { createMock } from './mock.ts'

const app = 'http://localhost:3000'

test('a rebuilt request is unsafe unless gate attested its method', () => {
  assert.equal(methodOf(new Headers()), 'POST')
  assert.equal(methodOf(new Headers({ [methodHeader]: attestMethod('GET') })), 'GET')
  assert.equal(methodOf(new Headers({ [methodHeader]: attestMethod('delete') })), 'DELETE')
})

test('a forged attestation is ignored', () => {
  for (const forged of ['GET', 'GET not-the-token', 'GET ' + crypto.randomUUID(), ' ' + attestMethod('GET').split(' ')[1]]) {
    assert.equal(methodOf(new Headers({ [methodHeader]: forged })), 'POST', forged)
  }
})

test('a Server Action is a POST, whatever the attestation says', () => {
  assert.equal(methodOf(new Headers({ 'next-action': 'abc', [methodHeader]: attestMethod('GET') })), 'POST')
})

test('the rebuilt request keeps the path and the headers cross-origin protection reads', () => {
  const r = rebuildRequest(new Headers({
    host: 'localhost:3000', [pathHeader]: '/settings?tab=1', origin: 'https://evil.example', 'sec-fetch-site': 'cross-site', 'next-action': 'abc',
  }))
  assert.equal(r.url, app + '/settings?tab=1')
  assert.deepEqual(requestInfo(r), { method: 'POST', url: app + '/settings?tab=1', origin: 'https://evil.example', sec_fetch_site: 'cross-site' })
  assert.equal(rebuildRequest(new Headers({ host: 'localhost:3000', [pathHeader]: '//evil.example/x' })).url, app + '/')
})

test('a cross-site Server Action with a valid session cookie is refused', async () => {
  const mock = createMock()
  const auth = createTensile({ url: 'http://tensile-auth', appKey: 'tsx_test', fetch: mock.fetch, warn: () => {} })
  const s = mock.signIn(mock.addUser())
  const action = rebuildRequest(new Headers({
    host: 'localhost:3000', cookie: `__Host-session=${s.token}`, 'next-action': 'abc', 'sec-fetch-site': 'cross-site', origin: 'https://evil.example',
  }))
  const d = await decide(auth, action, { need: { action: 'profile.rename', human: true } })
  assert.equal(d.kind, 'refused')
  assert.equal(d.kind === 'refused' && d.problem.code, 'cross_origin')

  // An attested same-site page render with the same cookie passes, and so does a cross-site link to a page.
  const render = rebuildRequest(new Headers({ host: 'localhost:3000', cookie: `__Host-session=${s.token}`, [methodHeader]: attestMethod('GET'), 'sec-fetch-site': 'cross-site' }))
  assert.equal((await decide(auth, render, {})).kind, 'allowed')
  // Without gate, even a page render is checked as unsafe.
  const unattested = rebuildRequest(new Headers({ host: 'localhost:3000', cookie: `__Host-session=${s.token}`, 'sec-fetch-site': 'cross-site' }))
  assert.equal((await decide(auth, unattested, {})).kind, 'refused')
})

test('a path header that resolves to another host rebuilds as /', () => {
  for (const path of ['//evil.example/x', '/\\evil.example/x', '/\t/evil.example/x', 'https://evil.example/x', 'x']) {
    const r = rebuildRequest(new Headers({ host: 'localhost:3000', [pathHeader]: path }))
    assert.equal(r.url, `${app}/`, JSON.stringify(path))
  }
  const ok = rebuildRequest(new Headers({ host: 'localhost:3000', [pathHeader]: '/a/b?c=1' }))
  assert.equal(ok.url, `${app}/a/b?c=1`)
})
