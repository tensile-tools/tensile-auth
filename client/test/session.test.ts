import assert from 'node:assert/strict'
import { test } from 'node:test'

import { relayout, renders } from './dom.ts'

import type { SessionEvent } from '../src/client.ts'

const { Activity, Approval, Approvals, RecoveryCodes, Sessions } = await import('../src/elements/index.ts').then(m => ({
  Activity: m.ActivityLog, Approval: m.Approval, Approvals: m.Approvals, RecoveryCodes: m.RecoveryCodes, Sessions: m.Sessions,
}))

const tick = (ms = 20) => new Promise(r => setTimeout(r, ms))

const at = '2026-12-01T12:00:00Z'
const approval = {
  id: 'apr_1', state: 'pending', agent: { id: 'agt_1', name: 'Tour Bot' },
  action: { kind: 'task.paid', summary: 'Pay the plumber 120 dollars' }, expiresAt: '2026-12-01T12:05:00Z',
}

/** A client that answers like the server, and reports a lost session on 401 as the real client does. */
function fakeClient() {
  const listeners = new Set<(e: SessionEvent) => void>()
  const c = {
    signedIn: true,
    calls: 0,
    notify(type: SessionEvent['type']) { for (const fn of listeners) fn({ type }) },
    onSessionChange(fn: (e: SessionEvent) => void) { listeners.add(fn); return () => listeners.delete(fn) },
    answer<T>(data: T) {
      c.calls++
      if (!c.signedIn) {
        c.notify('session-lost')
        return Promise.resolve({ outcome: 'problem' as const, problem: { status: 401, code: 'unauthenticated', title: 'Sign in again' } })
      }
      return Promise.resolve({ outcome: 'ok' as const, data })
    },
    sessions() {
      return c.answer({ current: 'ses_1', items: [{ id: 'ses_1', kind: 'device', device: 'MacBook of Pat', createdAt: at, lastSeenAt: at, expiresAt: at, children: [] }] })
    },
    activity() {
      return c.answer({ items: [{ seq: 1, kind: 'agent_created', at, byAgent: true, agent: { id: 'agt_1', name: 'Pat’s MacBook helper' } }], chain: { state: 'unknown', verified: false } })
    },
    approvals() { return c.answer([approval]) },
    approval() { return c.answer(approval) },
    enter() { c.signedIn = true; c.notify('signed-in'); return Promise.resolve({ outcome: 'ok' as const, data: {} }) },
    /** The session ends elsewhere, for example revoked in another tab. */
    lose() { c.signedIn = false; c.notify('session-lost') },
  }
  return c
}

function mount<T extends { client: unknown; connectedCallback(): void; shadowRoot: unknown }>(el: T, client: ReturnType<typeof fakeClient>): () => string {
  el.client = client
  el.connectedCallback()
  return () => (el.shadowRoot as { text: string }).text
}

for (const [name, make, secret] of [
  ['<tensile-sessions>', () => new Sessions(), 'MacBook of Pat'],
  ['<tensile-activity>', () => new Activity(), 'MacBook helper'],
  ['<tensile-approvals>', () => { const e = new Approvals(); e.setAttribute('refresh', '0'); return e }, 'Tour Bot'],
  ['<tensile-approval>', () => { const e = new Approval(); e.setAttribute('approval-id', 'apr_1'); return e }, 'Tour Bot'],
] as const) {
  test(`${name}: a lost session clears the person's data at once, without a request loop`, async () => {
    const c = fakeClient()
    const view = mount(make() as never, c)
    await tick()
    assert.ok(view().includes(secret), `loaded: ${view()}`)
    const loaded = c.calls

    c.lose()
    assert.ok(!view().includes(secret), `after session-lost the shadow DOM still holds ${secret}`)
    assert.ok(!view().includes('Pay the plumber'), 'the approval summary stays')
    assert.match(view(), /signed out|Sign in/)
    assert.match(view(), /data-do="session-sign-in"/, 'no sign-in prompt')

    // More lost-session and sign-out events, from other tabs, fetch nothing.
    c.notify('session-lost')
    c.notify('signed-out')
    await tick(60)
    assert.equal(c.calls, loaded, 'the element fetched after the session ended')

    // The next sign-in reloads once.
    c.signedIn = true
    c.notify('signed-in')
    await tick()
    assert.equal(c.calls, loaded + 1, 'the element should reload exactly once after sign-in')
    assert.ok(view().includes(secret))
  })
}

test('<tensile-approval> opened signed out asks once, then shows the request after sign-in', async () => {
  const c = fakeClient()
  c.signedIn = false
  const el = new Approval()
  el.setAttribute('approval-id', 'apr_1')
  const view = mount(el as never, c)
  await tick(60)
  assert.equal(c.calls, 1, 'a signed-out load must not loop')
  assert.match(view(), /Sign in/)
  assert.ok(!view().includes('Tour Bot'))
  c.enter()
  await tick()
  assert.equal(c.calls, 2)
  assert.ok(view().includes('Tour Bot'))
})

/** A promise and the function that settles it. */
function deferred<T>() {
  let resolve!: (v: T) => void
  const promise = new Promise<T>(r => { resolve = r })
  return { promise, resolve }
}

const sessionsOf = (device: string) => ({
  outcome: 'ok' as const,
  data: { current: 'ses_1', items: [{ id: 'ses_1', kind: 'device', device, createdAt: at, lastSeenAt: at, expiresAt: at, children: [] }] },
})

test('a slow load that resolves after the session is lost doesn\'t render', async () => {
  const c = fakeClient()
  const slow = deferred<ReturnType<typeof sessionsOf>>()
  c.sessions = () => { c.calls++; return slow.promise as never }
  const view = mount(new Sessions() as never, c)
  await tick()
  assert.equal(c.calls, 1, 'the load started')

  c.lose()
  const from = renders.length
  slow.resolve(sessionsOf('MacBook of Pat'))
  await tick()
  assert.ok(!view().includes('MacBook of Pat'), 'the stale load rendered the person\'s data')
  assert.ok(!renders.slice(from).some(h => h.includes('MacBook of Pat')), 'a frame showed the stale data')
  assert.match(view(), /signed out/)
})

test('signing in as a different person never shows the previous person\'s data', async () => {
  const c = fakeClient()
  c.sessions = () => { c.calls++; return Promise.resolve(sessionsOf('MacBook of Pat')) as never }
  const el = new Sessions()
  const view = mount(el as never, c)
  await tick()
  assert.ok(view().includes('MacBook of Pat'))

  // A reload of Pat's sessions is still running when Pat signs out and Sam signs in.
  const patLate = deferred<ReturnType<typeof sessionsOf>>()
  const sam = deferred<ReturnType<typeof sessionsOf>>()
  const answers = [patLate.promise, sam.promise]
  c.sessions = () => { c.calls++; return answers.shift() as never }
  el.reload()
  c.notify('signed-out')
  c.notify('signed-in') // Sam
  const from = renders.length
  assert.ok(!view().includes('MacBook of Pat'), 'Pat\'s data shows right after Sam signs in')

  patLate.resolve(sessionsOf('MacBook of Pat'))
  await tick()
  sam.resolve(sessionsOf('Pixel of Sam'))
  await tick()
  assert.ok(view().includes('Pixel of Sam'))
  assert.ok(!renders.slice(from).some(h => h.includes('MacBook of Pat')), 'a frame after Sam signed in showed Pat\'s data')
})

test('signing in straight from one person to another, with no sign-out, drops the first person\'s data', async () => {
  const c = fakeClient()
  c.sessions = () => { c.calls++; return Promise.resolve(sessionsOf('MacBook of Pat')) as never }
  const view = mount(new Sessions() as never, c)
  await tick()
  const sam = deferred<ReturnType<typeof sessionsOf>>()
  c.sessions = () => { c.calls++; return sam.promise as never }
  const from = renders.length
  c.notify('signed-in')
  assert.ok(!view().includes('MacBook of Pat'))
  sam.resolve(sessionsOf('Pixel of Sam'))
  await tick()
  assert.ok(view().includes('Pixel of Sam'))
  assert.ok(!renders.slice(from).some(h => h.includes('MacBook of Pat')))
})

test('elements that share a client show one signed-out prompt between them', async () => {
  const c = fakeClient()
  const inbox = new Approvals()
  inbox.setAttribute('refresh', '0')
  const els = [inbox, new Sessions(), new Activity()]
  const views = els.map(el => mount(el as never, c))
  await tick()
  c.lose()
  const prompts = views.filter(v => /data-do="session-sign-in"/.test(v()))
  assert.equal(prompts.length, 1, 'more than one element shows the signed-out prompt')
  assert.match(views[0](), /signed out/, 'the first element shows the prompt')
  for (const el of els.slice(1)) assert.ok(el.hasAttribute('data-off'), 'a second element still takes space')
  assert.ok(!els[0].hasAttribute('data-off'))

  // The element that showed the prompt leaves the page: the next one shows it.
  ;(els[0] as unknown as { isConnected: boolean }).isConnected = false
  els[0].disconnectedCallback()
  assert.match(views[1](), /data-do="session-sign-in"/, 'the prompt did not move to the next element')
  assert.ok(!els[1].hasAttribute('data-off'))

  // After sign-in, each element shows its own content again.
  c.signedIn = true
  c.notify('signed-in')
  await tick()
  assert.ok(views[1]().includes('MacBook of Pat'))
  assert.ok(views[2]().includes('MacBook helper'))
  assert.ok(!els[2].hasAttribute('data-off'))
})

test('an element on its own still shows the signed-out prompt', async () => {
  const c = fakeClient()
  const el = new Sessions()
  const view = mount(el as never, c)
  await tick()
  c.lose()
  assert.match(view(), /data-do="session-sign-in"/)
  assert.ok(!el.hasAttribute('data-off'))
})

test('<tensile-recovery-codes> drops the codes it shows when the session ends', async () => {
  const c = fakeClient()
  const el = new RecoveryCodes()
  const view = mount(el as never, c)
  await tick()
  ;(el as unknown as { codes: string[] }).codes = ['ABCD-EFGH-JKLM']
  el.update()
  assert.ok(view().includes('ABCD-EFGH-JKLM'))
  c.lose()
  assert.ok(!view().includes('ABCD-EFGH-JKLM'), 'the codes stay on screen after the session ended')
  assert.match(view(), /signed out/)
})

const { TwoStep } = await import('../src/elements/index.ts')

/** A client whose authenticator app has status s, and that records removals. */
function twoStepClient(s: { enrolled: boolean; confirmed: boolean; locked: boolean; since?: string }) {
  const c = Object.assign(fakeClient(), {
    removed: 0,
    totpStatus() { return c.answer(s) },
    removeTOTP() { c.removed++; return c.answer({ enrolled: false, confirmed: false, locked: false }) },
    enrollTOTP() { return c.answer({ uri: 'otpauth://totp/Tensile:pat?secret=JBSWY3DPEHPK3PXP&issuer=Tensile' }) },
  })
  return c
}

const act = (el: unknown, name: string) => (el as { act(n: string, f: unknown): Promise<void> }).act(name, {})

test('<tensile-two-step> says the authenticator app is on, and removes it after asking', async () => {
  const c = twoStepClient({ enrolled: true, confirmed: true, locked: false, since: at })
  const el = new TwoStep()
  const view = mount(el as never, c)
  await tick()
  assert.match(view(), /Your authenticator app <span class="j">is on.<\/span>/)
  assert.match(view(), /data-do="replace"/)
  assert.match(view(), /data-do="remove"/)
  assert.ok(!view().includes('Save your recovery codes'), 'it offers setup to a person whose app is on')

  await act(el, 'remove')
  assert.match(view(), /Remove your authenticator app\?/)
  assert.equal(c.removed, 0, 'it removed the app before the person confirmed')
  await act(el, 'cancel')
  assert.match(view(), /is on\./)
  await act(el, 'remove')
  await act(el, 'remove-confirm')
  assert.equal(c.removed, 1)
  assert.match(view(), /no longer asks for a code/)
  assert.match(view(), /data-do="setup"/)
})

test('<tensile-two-step> replaces the app in two steps, without new recovery codes', async () => {
  const c = twoStepClient({ enrolled: true, confirmed: true, locked: false, since: at })
  const el = new TwoStep()
  const view = mount(el as never, c)
  await tick()
  await act(el, 'replace')
  assert.match(view(), /Replace your authenticator app\?/)
  await act(el, 'replace-confirm')
  assert.equal(c.removed, 1)
  assert.match(view(), /in two steps/)
  assert.match(view(), /Scan the code with your app/)
  assert.ok(!view().includes('Save your recovery codes'))
})

test('<tensile-two-step> says a locked app is locked and offers to set it up again', async () => {
  const c = twoStepClient({ enrolled: true, confirmed: true, locked: true, since: at })
  const el = new TwoStep()
  const view = mount(el as never, c)
  await tick()
  assert.match(view(), /is locked\./)
  assert.match(view(), /data-do="set-up-again"/)
  assert.ok(!view().includes('is on.'))
  await act(el, 'set-up-again')
  assert.match(view(), /Scan the code with your app/)
  assert.equal(c.removed, 0, 'setting a locked app up again removes nothing first')
})

test('<tensile-two-step> sets the app up when there is none, or it was never confirmed', async () => {
  for (const s of [{ enrolled: false, confirmed: false, locked: false }, { enrolled: true, confirmed: false, locked: false }]) {
    const c = twoStepClient(s)
    const view = mount(new TwoStep() as never, c)
    assert.ok(!view().includes('Save your recovery codes'), 'it shows setup before the status loads')
    await tick()
    assert.match(view(), /Save your recovery codes/)
    assert.ok(!view().includes('is on.'))
  }
})

test('<tensile-two-step> forgets the status when the session ends', async () => {
  const c = twoStepClient({ enrolled: true, confirmed: true, locked: false, since: at })
  const view = mount(new TwoStep() as never, c)
  await tick()
  assert.match(view(), /is on\./)
  c.lose()
  assert.ok(!view().includes('is on.'))
  assert.match(view(), /signed out/)
})

test('an app connection shows as that app and isn\'t counted as a device', async () => {
  const c = fakeClient()
  const app = { id: 'ses_2', kind: 'app', client: 'Claude Code', createdAt: at, lastSeenAt: at, expiresAt: at, children: [] }
  c.sessions = () => {
    c.calls++
    return Promise.resolve({
      outcome: 'ok' as const,
      data: { current: 'ses_1', items: [{ ...sessionsOf('MacBook of Pat').data.items[0]!, children: [] }, app] },
    }) as never
  }
  const view = mount(new Sessions() as never, c)
  await tick()
  assert.ok(view().includes('Claude Code'), view())
  assert.match(view(), /1 device(?!s)/)
})

const { SignIn } = await import('../src/elements/index.ts')

test('<tensile-sign-in> starts passkey autofill only once it is shown', async () => {
  let autofills = 0
  const c = { ...fakeClient(), autofill() { autofills++; return new Promise(() => {}) } }
  const el = new SignIn() as unknown as { shown: boolean; client: unknown; connectedCallback(): void; shadowRoot: unknown }
  el.shown = false
  mount(el as never, c as never)
  await tick()
  relayout()
  await tick()
  assert.equal(autofills, 0, 'a hidden element asked for autofill')
  el.shown = true
  relayout()
  await tick()
  assert.equal(autofills, 1)
  relayout()
  await tick()
  assert.equal(autofills, 1, 'autofill started twice')
})

test('<tensile-sign-in> that is shown starts passkey autofill at once', async () => {
  let autofills = 0
  const c = { ...fakeClient(), autofill() { autofills++; return new Promise(() => {}) } }
  mount(new SignIn() as never, c as never)
  await tick()
  assert.equal(autofills, 1)
})
