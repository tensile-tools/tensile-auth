import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'

import { attrName, defaults, fromAttr, onAccent, propName, resolve } from '../src/elements/config.ts'
import { amount, asAction, lastUsed } from '../src/elements/format.ts'
import { encodeQR, qrPath } from '../src/elements/qr.ts'
import { returnToFrom, safeReturnTo, withReturnTo } from '../src/elements/returnto.ts'
import { english, plain, runs } from '../src/elements/text.ts'

test('options merge in order, and bad values fall back', () => {
  const o = resolve({ appName: 'Global', theme: 'dark', text: { or: 'or else' } }, { appName: 'Config' }, { accent: '#7c4dff' }, { theme: 'nope', accent: 'red;}', methods: 'passkey' })
  assert.equal(o.appName, 'Config')
  assert.equal(o.theme, 'dark', 'an unknown choice keeps the layer below')
  assert.equal(o.accent, '#7c4dff', 'an accent that is not a hex colour is ignored')
  assert.equal(o.methods, 'passkey')
  assert.equal(o.text.or, 'or else')
  assert.equal(resolve().first, defaults.first)
})

test('attributes read as options', () => {
  assert.equal(attrName('recoveryCodes'), 'recovery-codes')
  assert.equal(propName('logo-src'), 'logoSrc')
  assert.equal(fromAttr('autofill', ''), true)
  assert.equal(fromAttr('autofill', 'false'), false)
  assert.equal(fromAttr('autofill', null), undefined)
  assert.deepEqual(fromAttr('text', '{"or":"o"}'), { or: 'o' })
  assert.equal(fromAttr('text', '{nope'), undefined)
})

test('text on the accent has the better contrast', () => {
  assert.equal(onAccent('#7c4dff'), '#fff')
  assert.equal(onAccent('#0a84ff'), '#111', 'white on this blue is under 4.5:1')
  assert.equal(onAccent('#12a150'), '#111')
  assert.equal(onAccent('#000'), '#fff')
})

test('text templates split into runs, and values never add markup', () => {
  assert.deepEqual(runs('Welcome back [to {appName}.]').map(r => r.kind), ['key', 'join'])
  assert.deepEqual(runs('*Nothing has changed.* [All {count} entries.]').map(r => r.kind), ['ok', 'key', 'join'])
  assert.deepEqual(runs('{agent} [wants to] {action}').map(r => r.kind), ['value', 'key', 'join', 'key', 'value'])
  assert.equal(plain('Welcome back [to {appName}.]', { appName: '[Acme]*!' }), 'Welcome back to [Acme]*!.')
  assert.equal(plain('Hello!'), 'Hello!')
  for (const [k, v] of Object.entries(english)) assert.ok(v.length > 0, k)
})

test('amounts, summaries, and times read as the design shows them', () => {
  assert.deepEqual(amount('31.40', 'USD', 'en-US'), { sign: '$', number: '31.40', text: '$31.40' })
  assert.equal(amount('148920.00', 'USD', 'en-US')?.number, '148,920.00')
  assert.equal(amount('1e9'), undefined)
  assert.equal(amount('5', 'NOPE'), undefined)
  assert.equal(asAction('Delete the repository acme/api'), 'delete the repository acme/api.')
  assert.equal(asAction('GitHub sync'), 'GitHub sync.')
  const now = new Date('2026-12-01T14:32:00')
  assert.equal(lastUsed('2026-12-01T14:31:30', now).key, 'time.now')
  assert.deepEqual(lastUsed('2026-12-01T14:20:00', now), { key: 'time.minutes', vars: { count: 12 } })
  assert.equal(lastUsed('2026-11-30T09:00:00', now).key, 'time.yesterday')
})

test('the QR code matches the reference encoder', () => {
  // Golden SHA-256 prefixes of the module grids, checked once against
  // Project Nayuki's algorithm as uqr 0.1.3 implements it, at level M.
  const cases: Array<[string, number]> = [
    ['hello world', 21],
    ['otpauth://totp/Tensile:usr_abcdefghijklmnopqrstuvwxyz012345?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Tensile&algorithm=SHA1&digits=6&period=30', 49],
    ['x'.repeat(200), 57],
  ]
  const golden = ['851bd1031e2539fc', '858af35c976ee2d4', '1e21180d1f36a922']
  cases.forEach(([text, size], i) => {
    const q = encodeQR(text)
    assert.equal(q.size, size)
    const grid = q.dark.map(r => r.map(v => (v ? 1 : 0)).join('')).join('\n')
    assert.equal(createHash('sha256').update(grid).digest('hex').slice(0, 16), golden[i])
  })
  assert.match(qrPath(encodeQR('a')), /^M\d+ \d+h1v1h-1z/)
  assert.throws(() => encodeQR('x'.repeat(500)), RangeError)
})

test('return_to accepts only a relative path on this origin', () => {
  for (const good of [
    '/', '/approve/apr_abc', '/login/device?user_code=ABCD-EFGH', '/a/b?x=1&y=%2F%2Fevil',
    '/a/...', '/a/.b/c', '/a/b..', '/a?next=/.//evil.example',
  ]) {
    assert.equal(safeReturnTo(good), good, good)
  }
  for (const bad of [
    '', 'approve', './approve', '../approve',
    '//evil.example', '//evil.example/approve', '///evil.example',
    '/\\evil.example', '\\\\evil.example', '/approve\\..\\..\\evil',
    'https://evil.example/', 'http://app.example/approve', 'javascript:alert(1)', 'data:text/html,x',
    '/%2F%2Fevil.example', '/%5Cevil.example', '/%0d%0aLocation:%20https://evil.example', '/approve\r\nx',
    '/approve\tx', '/approve x', '/\u0000', '/approve#frag', '/%E0%A4%A', '/' + 'a'.repeat(2048),
    // Dot segments that resolve to a path starting with "//".
    '/.//evil.example', '/x/..//evil.example/a', '/%2e//evil.example', '/%2E%2E//evil.example',
    '/x/%2e%2e//evil.example', '/x/%2E.//evil.example', '/x/..%2F%2Fevil.example', '/x/%252e%252e//evil.example',
    '/.', '/..', '/a/./b', '/a/../b', '/a/.?x=1',
  ]) {
    assert.equal(safeReturnTo(bad), undefined, JSON.stringify(bad))
  }
  assert.equal(safeReturnTo(null), undefined)
})

test('return_to comes from the query, and links carry it on', () => {
  assert.equal(returnToFrom('?return_to=%2Fapprove%2Fapr_abc'), '/approve/apr_abc')
  assert.equal(returnToFrom('?return_to=https%3A%2F%2Fevil.example'), undefined)
  assert.equal(returnToFrom('?return_to=%2F%2Fevil.example'), undefined)
  assert.equal(returnToFrom('?return_to=%2F.%2F%2Fevil.example'), undefined)
  assert.equal(returnToFrom(''), undefined)
  assert.equal(withReturnTo('https://app.example/signin', '/approve/apr_abc'), 'https://app.example/signin?return_to=%2Fapprove%2Fapr_abc')
  assert.equal(withReturnTo('https://app.example/signin?x=1', '/a?b=c'), 'https://app.example/signin?x=1&return_to=%2Fa%3Fb%3Dc')
  assert.equal(withReturnTo('https://app.example/signin', undefined), 'https://app.example/signin')
  assert.equal(withReturnTo('https://app.example/signin', '//evil.example'), 'https://app.example/signin')
  assert.equal(withReturnTo('https://app.example/signin', '/x/..//evil.example'), 'https://app.example/signin')
})
