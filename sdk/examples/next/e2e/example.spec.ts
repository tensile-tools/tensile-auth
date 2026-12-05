import { expect, test, type BrowserContext, type Page } from '@playwright/test'

// Adds Chromium's virtual authenticator to a page, so passkeys work
// without a person. Returns the CDP session and the authenticator's ID.
async function authenticator(page: Page) {
  const cdp = await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true },
  })
  return { cdp, authenticatorId }
}

async function signUp(page: Page, name = 'Alice') {
  await page.goto('/sign-in')
  await page.getByLabel('Name').fill(name)
  await page.getByRole('button', { name: 'Create an account' }).click()
  await expect(page.getByTestId('home-user')).toBeVisible()
}

const sessionCookie = async (context: BrowserContext) => (await context.cookies()).find(c => c.name === '__Host-session')

test('passkey sign-up, sign-out, and sign-in', async ({ page }) => {
  await authenticator(page)
  await signUp(page)
  const cookie = await sessionCookie(page.context())
  expect(cookie?.httpOnly).toBe(true)
  expect(cookie?.secure).toBe(true)
  expect(cookie?.sameSite).toBe('Lax')
  await page.getByRole('button', { name: 'Sign out' }).click()
  await expect(page.getByRole('link', { name: 'Sign in' })).toBeVisible()
  await page.goto('/sign-in')
  await page.getByRole('button', { name: 'Sign in with a passkey' }).click()
  await expect(page.getByTestId('home-user')).toBeVisible()
})

test('a signed-out visit to settings goes to sign-in and comes back', async ({ page }) => {
  await authenticator(page)
  await page.goto('/settings')
  await expect(page).toHaveURL(/\/sign-in\?next=%2Fsettings$/)
  await page.getByLabel('Name').fill('Bob')
  await page.getByRole('button', { name: 'Create an account' }).click()
  await expect(page).toHaveURL(/\/settings$/)
  await expect(page.getByRole('heading', { name: 'Settings' })).toBeVisible()
})

test('a cookie rotated during a page render reaches the browser and the page', async ({ page, request }) => {
  await authenticator(page)
  await signUp(page)
  const before = await sessionCookie(page.context())
  await request.post('http://127.0.0.1:8787/mock/rotate')
  // gate in proxy.ts checks first, so the rotation lands there, where
  // cookies can be set, and the page renders with the new cookie.
  await page.goto('/settings')
  await expect(page.getByRole('heading', { name: 'Settings' })).toBeVisible()
  const after = await sessionCookie(page.context())
  expect(after?.value).toMatch(/^tss_/)
  expect(after?.value).not.toBe(before?.value)
  await page.goto('/')
  await expect(page.getByTestId('home-user')).toBeVisible()
})

test('a stale session steps up, through sign-in or the step-up page', async ({ page, request }) => {
  await authenticator(page)
  await signUp(page)
  await page.goto('/security')
  await expect(page.getByRole('heading', { name: 'Security' })).toBeVisible()

  await request.post('http://127.0.0.1:8787/mock/age', { data: { seconds: 3600 } })
  await page.goto('/security')
  await expect(page).toHaveURL(/\/sign-in\?next=%2Fsecurity$/)
  // Settings needs a person, not a recent proof, so it still opens.
  await page.goto('/settings')
  await expect(page.getByRole('heading', { name: 'Settings' })).toBeVisible()

  // The browser client's step-up makes the session fresh again.
  await page.goto('/step-up?next=/security')
  await page.getByRole('button', { name: 'Confirm with a passkey' }).click()
  await expect(page.getByRole('heading', { name: 'Security' })).toBeVisible()
})

test('an agent asks, the person approves with a passkey, and the agent retries once', async ({ page, request }) => {
  await authenticator(page)
  await signUp(page)
  // The app's backend creates an agent for the person and hands it a token.
  const created = await page.request.post('/api/agents', { headers: { origin: 'http://localhost:3000' } })
  expect(created.status()).toBe(201)
  const { token } = (await created.json()) as { token: string }
  const agent = { authorization: `Bearer ${token}` }

  const first = await request.delete('/api/repos/7', { headers: agent })
  expect(first.status()).toBe(403)
  const problem = (await first.json()) as { code: string; challenge: { approval: { id: string; url: string; wait_hint?: string } } }
  expect(problem.code).toBe('human_required')
  const { id, url } = problem.challenge.approval
  // The route's { wait: 25 } is the wait the refusal offers.
  expect(problem.challenge.approval.wait_hint).toBe('wait=25')

  await page.goto(url)
  await expect(page.getByTestId('approval-summary')).toHaveText('Delete the repository 7')
  await page.getByRole('button', { name: 'Approve with a passkey' }).click()
  await expect(page.getByTestId('approval-state')).toHaveText('approved')

  const second = await request.delete('/api/repos/7', { headers: { ...agent, 'tensile-approval': id, prefer: 'wait=25' } })
  expect(second.status()).toBe(200)
  const third = await request.delete('/api/repos/7', { headers: { ...agent, 'tensile-approval': id } })
  expect(third.status()).toBe(403)
})

test('a revocation from a second browser refuses the next request', async ({ browser }) => {
  const a = await browser.newContext()
  const pageA = await a.newPage()
  const { cdp, authenticatorId } = await authenticator(pageA)
  await signUp(pageA, 'Carol')
  expect((await pageA.request.get('/api/me')).status()).toBe(200)

  // The second browser gets a copy of the same passkey, then signs in.
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId })
  const b = await browser.newContext()
  const pageB = await b.newPage()
  const second = await authenticator(pageB)
  await second.cdp.send('WebAuthn.addCredential', { authenticatorId: second.authenticatorId, credential: credentials[0] })
  await pageB.goto('/sign-in')
  await pageB.getByRole('button', { name: 'Sign in with a passkey' }).click()
  await expect(pageB.getByTestId('home-user')).toBeVisible()

  const revoke = await pageB.request.post('/auth/sessions/revoke-others', { headers: { origin: 'http://localhost:3000' } })
  expect(revoke.status()).toBe(204)
  const after = await pageA.request.get('/api/me')
  expect(after.status()).toBe(401)
  expect(((await after.json()) as { code: string }).code).toBe('unauthenticated')
  expect((await pageB.request.get('/api/me')).status()).toBe(200)
  await a.close()
  await b.close()
})

test('a Server Action works same-site and is refused cross-site, even with a valid cookie', async ({ page, request }) => {
  await authenticator(page)
  await signUp(page)
  await page.goto('/profile')
  await expect(page.getByTestId('plan')).toHaveText('free')

  // The page render was attested as a GET by gate.
  const checks = async () => (await (await request.get('http://127.0.0.1:8787/mock/checks')).json()) as { method: string; url: string; sec_fetch_site?: string }[]
  expect((await checks()).at(-1)).toMatchObject({ method: 'GET', url: 'http://localhost:3000/profile' })

  // Same-site, from the page: the action runs, and its check is a POST.
  await page.getByLabel('Plan').fill('pro')
  await page.getByRole('button', { name: 'Save' }).click()
  await expect(page.getByTestId('plan')).toHaveText('pro')
  expect((await checks()).at(-1)).toMatchObject({ method: 'POST', sec_fetch_site: 'same-origin' })

  // Cross-site, with the person's cookie. Origin matches the host, so
  // Next.js's own action check lets it through, and only the SDK's check
  // can refuse it.
  const html = await (await page.request.get('/profile')).text()
  const id = /\$ACTION_ID_([0-9a-f]+)/.exec(html)?.[1]
  expect(id).toBeTruthy()
  const forged = await page.request.post('/profile', {
    headers: { 'next-action': id!, origin: 'http://localhost:3000', 'sec-fetch-site': 'cross-site' },
    multipart: { plan: 'hacked' },
  })
  expect(forged.ok()).toBe(false)
  expect((await checks()).at(-1)).toMatchObject({ method: 'POST', sec_fetch_site: 'cross-site' })
  await page.goto('/profile')
  await expect(page.getByTestId('plan')).toHaveText('pro')
})

test('forged forwarded headers never become the client address', async ({ page, request }) => {
  await authenticator(page)
  await signUp(page)
  const forged = { 'x-forwarded-for': '6.6.6.6', 'x-real-ip': '6.6.6.6' }
  expect((await page.request.get('/api/me', { headers: forged })).status()).toBe(200)
  const checks = (await (await request.get('http://127.0.0.1:8787/mock/checks')).json()) as { client_ip?: string }[]
  // The example sets no trustProxy, and Next.js has no socket address to offer.
  expect(checks.at(-1)?.client_ip).toBeUndefined()
  const echo = (await (await page.request.get('/auth/echo', { headers: forged })).json()) as { headers: Record<string, string> }
  expect(echo.headers['tensile-client-ip']).toBeUndefined()
})

test('the proxy refuses the app API and a cross-site browser request', async ({ request }) => {
  expect((await request.post('/auth/..%2fv1/check')).status()).toBe(404)
  const cross = await request.post('/auth/sign-out', { headers: { 'sec-fetch-site': 'cross-site', origin: 'https://evil.example' } })
  expect(cross.status()).toBe(403)
})
