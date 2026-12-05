'use client'

import { createAuthClient } from '@tensile-tools/auth-client'

export function SignOut() {
  return (
    <button onClick={async () => { await createAuthClient().signOut(); location.href = '/' }}>Sign out</button>
  )
}
