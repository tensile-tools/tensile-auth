import { revalidatePath } from 'next/cache'

import { auth } from '@/lib/auth'
import { db } from '@/lib/db'

// A Server Action: a POST that changes data, so its check is unsafe and
// a cross-site request is refused even with a valid session cookie.
async function rename(form: FormData) {
  'use server'
  const p = await auth.require({ action: 'profile.rename', human: true })
  const user = await db.user.findUniqueOrThrow({ where: { authUserId: p.user } })
  user.plan = String(form.get('plan') ?? user.plan)
  revalidatePath('/profile')
}

export default async function Profile() {
  const p = await auth.require({ action: 'profile.view', human: true })
  const user = await db.user.findUniqueOrThrow({ where: { authUserId: p.user } })
  return (
    <main>
      <h1>Profile</h1>
      <p data-testid="plan">{user.plan}</p>
      <form action={rename}>
        <label>Plan <input name="plan" defaultValue={user.plan} /></label>
        <button type="submit">Save</button>
      </form>
    </main>
  )
}
