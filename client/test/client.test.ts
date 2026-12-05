import assert from 'node:assert/strict'
import { afterEach, beforeEach, test } from 'node:test'

import { createAuthClient, deriveKey, fromBase64url, ProblemError, readProblem, toBase64url, type SessionEvent } from '../src/index.ts'

type Call = { url: string; body?: unknown }

/** A scripted server: each route answers with the next response in its list. */
function server(routes: Record<string, Array<() => Response>>) {
  const calls: Call[] = []
  const fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = String(input)
    calls.push({ url, body: init?.body ? JSON.parse(String(init.body)) : undefined })
    const next = routes[url]?.shift()
    if (!next) throw new Error(`unexpected request to ${url}`)
    return next()
  }
  return { fetch: fetch as typeof globalThis.fetch, calls }
}

const json = (body: unknown, status = 200, type = 'application/json') =>
  () => new Response(JSON.stringify(body), { status, headers: { 'content-type': type } })
const problem = (p: Record<string, unknown>) => json({ type: 'urn:tensile:auth:problem:' + p.code, title: 't', ...p }, Number(p.status), 'application/problem+json')
const options = json({ publicKey: { challenge: 'AAAA', allowCredentials: [], user: { id: 'AQ', name: 'a' }, excludeCredentials: [] } })

const fakeCredential = { id: 'cred-1', toJSON: () => ({ id: 'cred-1', type: 'public-key' }) }

let signals: Array<{ kind: string; o: unknown }> = []

function browser(get: (...args: unknown[]) => Promise<unknown>, create: (...args: unknown[]) => Promise<unknown> = get) {
  signals = []
  ;(globalThis as Record<string, unknown>).PublicKeyCredential = {
    parseRequestOptionsFromJSON: (o: unknown) => o,
    parseCreationOptionsFromJSON: (o: unknown) => o,
    getClientCapabilities: async () => ({ conditionalGet: true, immediateGet: false }),
    signalAllAcceptedCredentials: async (o: unknown) => { signals.push({ kind: 'all', o }) },
    signalUnknownCredential: async (o: unknown) => { signals.push({ kind: 'unknown', o }) },
    signalCurrentUserDetails: async (o: unknown) => { signals.push({ kind: 'user', o }) },
  }
  Object.defineProperty(globalThis.navigator, 'credentials', { value: { get, create }, configurable: true })
}

const named = (name: string) => Object.assign(new Error(name), { name })

beforeEach(() => browser(async () => fakeCredential))
afterEach(() => {
  delete (globalThis as Record<string, unknown>).PublicKeyCredential
})

test('signIn returns ok and tells every listener', async () => {
  const s = server({
    '/auth/passkey/sign-in/begin': [options],
    '/auth/passkey/sign-in/finish': [json({ user: 'alice' })],
  })
  const client = createAuthClient({ fetch: s.fetch, rpId: 'tensile.example' })
  const events: SessionEvent[] = []
  client.onSessionChange(e => events.push(e))
  const r = await client.signIn()
  assert.deepEqual(r, { outcome: 'ok', data: { user: 'alice' } })
  assert.deepEqual(s.calls[1].body, { id: 'cred-1', type: 'public-key' })
  assert.deepEqual(events, [{ type: 'signed-in' }])
  client.close()
})

test('a closed prompt or no passkey is one honest outcome', async () => {
  browser(async () => { throw named('NotAllowedError') })
  const s = server({ '/auth/passkey/sign-in/begin': [options] })
  const client = createAuthClient({ fetch: s.fetch, rpId: 'tensile.example' })
  assert.deepEqual(await client.signIn(), { outcome: 'no_passkey_or_cancelled' })
  client.close()
})

test('registering an authenticator twice says so', async () => {
  browser(async () => fakeCredential, async () => { throw named('InvalidStateError') })
  const s = server({ '/auth/passkey/add/begin': [options] })
  const client = createAuthClient({ fetch: s.fetch, rpId: 'tensile.example' })
  assert.deepEqual(await client.addPasskey({ label: 'phone' }), { outcome: 'already_registered' })
  assert.deepEqual(s.calls[0].body, { label: 'phone' })
  client.close()
})

test('a throttled begin returns the wait, and a rejection never deletes a passkey', async () => {
  const s = server({
    '/auth/passkey/sign-in/begin': [problem({ code: 'throttled', status: 429, retry_after: 12 }), options],
    '/auth/passkey/sign-in/finish': [problem({ code: 'factor_rejected', status: 401 })],
  })
  const client = createAuthClient({ fetch: s.fetch, rpId: 'tensile.example' })
  assert.deepEqual(await client.signIn(), { outcome: 'throttled', retryAfter: 12 })
  const r = await client.signIn()
  assert.equal(r.outcome, 'problem')
  assert.deepEqual(signals, [])
  client.close()
})

test('fetch steps up on a challenge, for its purpose, and retries once', async () => {
  const challenge = { action: 'secrets.edit', assurance: 'multi', satisfy_with: ['passkey'], purpose: { name: 'secrets.edit', resource: 'prod' } }
  const s = server({
    '/repos/x/secrets': [problem({ code: 'step_up_required', status: 403, challenge }), json({ ok: true })],
    '/auth/passkey/step-up/begin': [options],
    '/auth/passkey/step-up/finish': [json({})],
  })
  const client = createAuthClient({ fetch: s.fetch, rpId: 'tensile.example' })
  const res = await client.fetch('/repos/x/secrets', { method: 'PUT' })
  assert.equal(res.status, 200)
  assert.deepEqual(s.calls[1].body, { for: { name: 'secrets.edit', resource: 'prod' } })
  client.close()
})

test('fetch throws a ProblemError for refusals it can not fix', async () => {
  const s = server({ '/admin': [problem({ code: 'human_required', status: 403, fix: 'Ask a person.' })] })
  const client = createAuthClient({ fetch: s.fetch, rpId: 'tensile.example' })
  await assert.rejects(client.fetch('/admin'), (e: unknown) => e instanceof ProblemError && e.problem.code === 'human_required')
  client.close()
})

test('responses that are not problems still read as one', async () => {
  const p = await readProblem(new Response('oops', { status: 502, statusText: 'Bad Gateway' }))
  assert.equal(p.code, 'http_502')
  assert.equal(p.status, 502)
})

test('signing out in one tab reaches the others', async () => {
  const s = server({ '/auth/sign-out': [json({})] })
  const a = createAuthClient({ fetch: s.fetch, channel: 'test-tabs', rpId: 'x' })
  const b = createAuthClient({ channel: 'test-tabs', rpId: 'x' })
  const got = new Promise<SessionEvent>(resolve => b.onSessionChange(resolve))
  await a.signOut()
  assert.deepEqual(await got, { type: 'signed-out' })
  a.close()
  b.close()
})

test('syncPasskeys tells the password manager what still exists', async () => {
  const s = server({ '/auth/passkey/credentials': [json({ userId: 'AQ', credentialIds: ['c1'], name: 'alice' })] })
  const client = createAuthClient({ fetch: s.fetch, rpId: 'tensile.example' })
  await client.syncPasskeys()
  assert.deepEqual(signals.map(x => x.kind), ['all', 'user'])
  client.close()
})

test('base64url round-trips and PRF keys are non-extractable', async () => {
  const bytes = new Uint8Array([0, 251, 255, 1, 2])
  assert.deepEqual(new Uint8Array(fromBase64url(toBase64url(bytes))), bytes)
  const key = await deriveKey(new Uint8Array(32).buffer, 'secrets')
  assert.ok(typeof key !== 'string' && !key.extractable && key.algorithm.name === 'AES-GCM')
  assert.equal(await deriveKey(undefined, 'secrets'), 'unsupported')
})

test('without WebAuthn every ceremony is unsupported', async () => {
  delete (globalThis as Record<string, unknown>).PublicKeyCredential
  const client = createAuthClient({ fetch: server({}).fetch, rpId: 'x' })
  assert.deepEqual(await client.signIn(), { outcome: 'unsupported' })
  assert.deepEqual(await client.enter(), { outcome: 'unsupported' })
  client.close()
})

test('fetch remembers the fresh window and can step up first', async () => {
  const until = new Date(Date.now() + 60_000).toISOString()
  const fresh = () => new Response('{}', { status: 200, headers: { 'content-type': 'application/json', 'tensile-auth-fresh-until': until } })
  const s = server({
    '/auth/passkey/step-up/begin': [options],
    '/auth/passkey/step-up/finish': [json({})],
    '/secrets': [fresh, fresh],
  })
  const client = createAuthClient({ fetch: s.fetch, rpId: 'tensile.example' })
  await client.fetch('/secrets', { stepUpFirst: true })
  assert.deepEqual(s.calls.map(c => c.url), ['/auth/passkey/step-up/begin', '/auth/passkey/step-up/finish', '/secrets'])
  assert.equal(client.freshUntil?.toISOString(), until)
  await client.fetch('/secrets', { stepUpFirst: true })
  assert.equal(s.calls.length, 4, 'a fresh session steps up again')
  client.close()
})

test('a sign-in that needs TOTP says so, then finishes with the code', async () => {
  const s = server({
    '/auth/passkey/sign-in/begin': [options],
    '/auth/passkey/sign-in/finish': [json({ needs: ['totp'] })],
    '/auth/totp/verify': [json({ user: 'alice', assurance: 'multi' })],
  })
  const client = createAuthClient({ fetch: s.fetch, rpId: 'tensile.example' })
  const events: SessionEvent[] = []
  client.onSessionChange(e => events.push(e))
  assert.deepEqual(await client.signIn(), { outcome: 'needs_factor', needs: ['totp'] })
  assert.equal(events.length, 0, 'signed-in before the second factor')
  const r = await client.verifyTOTP('123456')
  assert.equal(r.outcome, 'ok')
  assert.deepEqual(s.calls[2].body, { code: '123456' })
  assert.deepEqual(events, [{ type: 'signed-in' }])
  client.close()
})

test('enter falls back to the normal prompt when immediate mediation is rejected', async () => {
  const modes: Array<string | undefined> = []
  browser(async (...args: unknown[]) => {
    const mediation = (args[0] as { mediation?: string }).mediation
    modes.push(mediation)
    if (mediation === 'immediate') throw new TypeError("'immediate' is not a valid enum value")
    throw named('NotAllowedError')
  })
  ;(globalThis as unknown as { PublicKeyCredential: Record<string, unknown> }).PublicKeyCredential.getClientCapabilities = async () => ({ immediateGet: true })
  const s = server({ '/auth/passkey/sign-in/begin': [options, options] })
  const client = createAuthClient({ fetch: s.fetch, rpId: 'tensile.example' })
  assert.deepEqual(await client.enter(), { outcome: 'no_passkey_or_cancelled' })
  assert.deepEqual(modes, ['immediate', undefined])
  client.close()
})

test('password sign-in settles like a passkey sign-in, and failures are problems', async () => {
  const s = server({
    '/auth/password/sign-in': [
      problem({ code: 'factor_rejected', status: 401 }),
      json({ needs: ['totp'] }),
      json({ user: 'alice', emailVerified: true }),
    ],
  })
  const client = createAuthClient({ fetch: s.fetch })
  const events: SessionEvent[] = []
  client.onSessionChange(e => events.push(e))
  const bad = await client.signInWithPassword({ email: 'a@example.com', password: 'nope' })
  assert.equal(bad.outcome, 'problem')
  assert.deepEqual(await client.signInWithPassword({ email: 'a@example.com', password: 'p' }), { outcome: 'needs_factor', needs: ['totp'] })
  const ok = await client.signInWithPassword({ email: 'a@example.com', password: 'p' })
  assert.deepEqual(ok, { outcome: 'ok', data: { user: 'alice', emailVerified: true } })
  assert.deepEqual(events, [{ type: 'signed-in' }])
  assert.deepEqual(s.calls[0].body, { email: 'a@example.com', password: 'nope' })
  client.close()
})

test('confirmEmail posts the code from the fragment once and removes it', async () => {
  const replaced: string[] = []
  const g = globalThis as Record<string, unknown>
  const saved = { location: g.location, history: g.history }
  g.location = { hash: '#code=tse_abc&next=1', pathname: '/confirm', search: '' }
  g.history = { replaceState: (_s: unknown, _t: string, url: string) => { replaced.push(url) } }
  try {
    const s = server({ '/auth/password/confirm': [json({ kind: 'password.sign_up', created: true })] })
    const client = createAuthClient({ fetch: s.fetch })
    const r = await client.confirmEmail()
    assert.equal(r.outcome, 'ok')
    assert.deepEqual(s.calls[0].body, { code: 'tse_abc' })
    assert.deepEqual(replaced, ['/confirm#next=1'])
    client.close()
  } finally {
    g.location = saved.location
    g.history = saved.history
  }
  const empty = createAuthClient({ fetch: server({}).fetch })
  const none = await empty.confirmEmail()
  assert.equal(none.outcome, 'problem')
  empty.close()
})

test('resetPassword signs every tab out', async () => {
  const s = server({ '/auth/password/reset': [json({ reset: true })] })
  const client = createAuthClient({ fetch: s.fetch })
  const events: SessionEvent[] = []
  client.onSessionChange(e => events.push(e))
  const r = await client.resetPassword({ code: 'tse_x', password: 'a long new passphrase' })
  assert.equal(r.outcome, 'ok')
  assert.deepEqual(s.calls[0].body, { code: 'tse_x', password: 'a long new passphrase', keepTokens: false })
  assert.deepEqual(events, [{ type: 'signed-out' }])
  client.close()
})

test('the account calls answer outcomes, and approve runs a passkey ceremony over the approval', async () => {
  const s = server({
    '/auth/approvals': [json({ items: [{ id: 'apr_1', state: 'pending' }] })],
    '/auth/approvals/apr_1/begin': [options],
    '/auth/approvals/apr_1/finish': [json({ state: 'approved' })],
    '/auth/approvals/apr_2/deny': [problem({ code: 'not_found', status: 404 })],
    '/auth/sessions/ses%2F1/revoke': [json({ revoked: true })],
    '/auth/activity?before=7': [json({ items: [], chain: { state: 'verified' } })],
  })
  const client = createAuthClient({ fetch: s.fetch, rpId: 'tensile.example' })
  const events: SessionEvent[] = []
  client.onSessionChange(e => events.push(e))
  assert.deepEqual(await client.approvals(), { outcome: 'ok', data: [{ id: 'apr_1', state: 'pending' }] })
  assert.deepEqual(await client.approve('apr_1'), { outcome: 'ok', data: { state: 'approved' } })
  assert.deepEqual(s.calls[2].body, { id: 'cred-1', type: 'public-key' })
  const denied = await client.deny('apr_2')
  assert.equal(denied.outcome === 'problem' && denied.problem.code, 'not_found')
  assert.equal((await client.revokeSession('ses/1')).outcome, 'ok')
  assert.equal((await client.activity({ before: 7 })).outcome, 'ok')
  assert.deepEqual(events, [], 'approving is not a sign-in')
  client.close()
})

test('the agent, token, claim, consent, and device calls use the server routes', async () => {
  const s = server({
    '/auth/agents/tree': [json({ sessions: [] })],
    '/auth/agents': [json({ id: 'agt_1', owner: 'usr_1', name: 'bot', scopes: [], created_at: 't' }, 201)],
    '/auth/agents/agt%2F1/delegate': [json({ token: 'tsa_x', session: 'ses_1', agent: 'agt_1', scopes: [], expires_at: 't' }, 201)],
    '/auth/agents/agt_1/revoke': [() => new Response(null, { status: 204 })],
    '/auth/tokens': [json({ token: 'tsp_x', session: 'ses_2', scopes: [], expires_at: 't' }, 201)],
    '/auth/claims/peek': [json({ agent: { name: 'bot' }, words: 'a b c' })],
    '/auth/claims/claim': [json({ id: 'agt_2', owner: 'usr_1', name: 'bot', scopes: [], created_at: 't' })],
    '/auth/oauth/requests/req_1': [json({ id: 'req_1', client_name: 'CLI' })],
    '/auth/oauth/requests/req_1/approve': [json({ redirect_to: 'https://client.example/cb?code=c' })],
    '/auth/oauth/requests/req_2/deny': [json({ redirect_to: 'https://client.example/cb?error=access_denied' })],
    '/auth/device/ABCD-EFGH': [json({ client_name: 'CLI', scopes: [] })],
    '/auth/device/ABCD-EFGH/approve': [() => new Response(null, { status: 204 })],
    '/auth/device/WXYZ-WXYZ/deny': [problem({ code: 'factor_rejected', status: 400 })],
  })
  const client = createAuthClient({ fetch: s.fetch })
  assert.equal((await client.agentsTree()).outcome, 'ok')
  const created = await client.createAgent({ name: 'bot' })
  assert.equal(created.outcome === 'ok' && created.data.id, 'agt_1')
  assert.deepEqual(s.calls[1].body, { name: 'bot', scopes: [] })
  const issued = await client.delegate('agt/1', { scopes: ['repo:read'] })
  assert.equal(issued.outcome === 'ok' && issued.data.token, 'tsa_x')
  assert.deepEqual(s.calls[2].body, { name: '', scopes: ['repo:read'], ttl_seconds: 0, key_thumbprint: '' })
  assert.equal((await client.revokeAgent('agt_1')).outcome, 'ok')
  assert.equal((await client.createToken({ name: 'ci' })).outcome, 'ok')
  assert.equal((await client.peekClaim('tsk_x')).outcome, 'ok')
  assert.equal((await client.claimAgent('tsk_x')).outcome, 'ok')
  const req = await client.authorization('req_1')
  assert.equal(req.outcome === 'ok' && req.data.client_name, 'CLI')
  const approved = await client.approveAuthorization('req_1')
  assert.equal(approved.outcome === 'ok' && approved.data.redirect_to, 'https://client.example/cb?code=c')
  assert.equal((await client.denyAuthorization('req_2')).outcome, 'ok')
  assert.equal((await client.deviceRequest('ABCD-EFGH')).outcome, 'ok')
  assert.equal((await client.approveDevice('ABCD-EFGH')).outcome, 'ok')
  const denied = await client.denyDevice('WXYZ-WXYZ')
  assert.equal(denied.outcome === 'problem' && denied.problem.code, 'factor_rejected')
  client.close()
})

test('signing out other devices steps up first when the server asks', async () => {
  const s = server({
    '/auth/sessions/revoke-others': [
      problem({ code: 'step_up_required', status: 403, challenge: { action: 'session.revoke_others', assurance: 'single', satisfy_with: ['passkey'] } }),
      json({ revoked: 2 }),
    ],
    '/auth/passkey/step-up/begin': [options],
    '/auth/passkey/step-up/finish': [json({ assurance: 'multi' })],
  })
  const client = createAuthClient({ fetch: s.fetch, rpId: 'tensile.example' })
  assert.deepEqual(await client.signOutOthers(), { outcome: 'ok', data: { revoked: 2 } })
  client.close()
})

test('the authenticator app status, and removing it steps up first when the server asks', async () => {
  const s = server({
    '/auth/totp/status': [json({ enrolled: true, confirmed: true, locked: false, since: '2026-12-01T12:00:00Z' })],
    '/auth/totp/remove': [
      problem({ code: 'step_up_required', status: 403, challenge: { action: 'totp.remove', assurance: 'single', satisfy_with: ['passkey'] } }),
      json({ enrolled: false, confirmed: false, locked: false }),
    ],
    '/auth/passkey/step-up/begin': [options],
    '/auth/passkey/step-up/finish': [json({ assurance: 'multi' })],
  })
  const client = createAuthClient({ fetch: s.fetch, rpId: 'tensile.example' })
  assert.deepEqual(await client.totpStatus(), { outcome: 'ok', data: { enrolled: true, confirmed: true, locked: false, since: '2026-12-01T12:00:00Z' } })
  assert.deepEqual(await client.removeTOTP(), { outcome: 'ok', data: { enrolled: false, confirmed: false, locked: false } })
  assert.deepEqual(s.calls.map(c => c.url), ['/auth/totp/status', '/auth/totp/remove', '/auth/passkey/step-up/begin', '/auth/passkey/step-up/finish', '/auth/totp/remove'])
  client.close()
})
