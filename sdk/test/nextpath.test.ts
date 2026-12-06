import assert from 'node:assert/strict'
import { test } from 'node:test'

import { nextPath } from '../examples/next/app/next-path.ts'

const origin = 'https://app.example'

test('the example app follows next only to a URL on its own origin', () => {
  const had = Object.getOwnPropertyDescriptor(globalThis, 'location')
  Object.defineProperty(globalThis, 'location', { value: { origin }, configurable: true })
  try {
    const q = (next: string) => '?' + new URLSearchParams({ next })
    assert.equal(nextPath(''), origin + '/')
    assert.equal(nextPath(q('/settings')), origin + '/settings')
    assert.equal(nextPath(q('/security?tab=keys#passkeys')), origin + '/security?tab=keys#passkeys')
    assert.equal(nextPath(q('/a/b/../c')), origin + '/a/c')
    for (const bad of [
      '//evil.example', '///evil.example', '/\\evil.example', '/\t/evil.example', '/\n/evil.example',
      'https://evil.example/', 'javascript:alert(1)', 'settings',
      // Dot segments that resolve to a path starting with "//".
      '/.//evil.example', '/x/..//evil.example/a', '/%2e//evil.example', '/%2E%2E//evil.example',
    ]) {
      assert.equal(nextPath(q(bad)), '/', JSON.stringify(bad))
    }
  } finally {
    if (had) Object.defineProperty(globalThis, 'location', had)
    else delete (globalThis as { location?: unknown }).location
  }
})
