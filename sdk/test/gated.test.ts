import assert from 'node:assert/strict'
import { test } from 'node:test'

import { gatedPath, matches } from '../src/gated.ts'

const open = ['/sign-in', '/sign-in']

test('gate never sends the sign-in page to itself, whatever the matcher', () => {
  // A Codex rehearsal wrote matcher: ['/'] to protect the home page, and
  // every page, the sign-in page included, redirected to sign-in forever.
  for (const matcher of [['/'], [/.*/], ['/sign-in'], undefined]) {
    assert.equal(gatedPath('/sign-in', matcher, open), false, String(matcher))
    assert.equal(gatedPath('/auth/me', matcher, open), false, String(matcher))
    assert.equal(gatedPath('/_next/static/x.js', matcher, open), false, String(matcher))
  }
})

test("'/' is the home page only", () => {
  assert.equal(gatedPath('/', ['/'], open), true)
  assert.equal(gatedPath('/sign-up', ['/'], open), false)
  assert.equal(gatedPath('/account', ['/'], open), false)
  // The regex a Claude Code rehearsal wrote for the same intent.
  assert.equal(gatedPath('/', [/^\/$/], open), true)
  assert.equal(gatedPath('/account', [/^\/$/], open), false)
})

test('a prefix ends at a segment boundary', () => {
  assert.ok(matches('/settings', '/settings'))
  assert.ok(matches('/settings/keys', '/settings'))
  assert.ok(matches('/settings/keys', '/settings/'))
  assert.ok(!matches('/settings-old', '/settings'))
  assert.ok(!matches('/sign-in-help', '/sign-in'))
})

test('with no matcher, every page is gated except the open and public ones', () => {
  assert.equal(gatedPath('/account', undefined, open), true)
  assert.equal(gatedPath('/sign-up', undefined, open), true)
  assert.equal(gatedPath('/sign-up', undefined, open, ['/sign-up']), false)
  assert.equal(gatedPath('/sign-in', undefined, open), false)
})

test('a separate step-up page is open too', () => {
  assert.equal(gatedPath('/step-up', ['/'], ['/sign-in', '/step-up']), false)
  assert.equal(gatedPath('/step-up', undefined, ['/sign-in', '/step-up']), false)
})
