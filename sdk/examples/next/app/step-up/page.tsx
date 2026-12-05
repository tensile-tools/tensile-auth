'use client'

import { createAuthClient } from '@tensile-tools/auth-client'
import { useState } from 'react'
import { nextPath } from '../next-path'

export default function StepUp() {
  const [message, setMessage] = useState('')
  return (
    <main>
      <h1>Confirm it&apos;s you</h1>
      <button onClick={async () => {
        const r = await createAuthClient().stepUp()
        if (r.outcome === 'ok') location.href = nextPath(location.search)
        else setMessage(r.outcome)
      }}>Confirm with a passkey</button>
      <p role="status">{message}</p>
    </main>
  )
}
