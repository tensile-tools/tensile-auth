import { auth } from '@/lib/auth'

// Needs a proof from the last 10 minutes. A stale session goes to the
// step-up page, which is the sign-in page unless `stepUp` names another.
export default async function Security() {
  const p = await auth.require({ action: 'security.view', human: true, within: '10m' })
  return (
    <main>
      <h1>Security</h1>
      <p data-testid="authenticated-at">Confirmed at {p.authenticated_at}</p>
    </main>
  )
}
