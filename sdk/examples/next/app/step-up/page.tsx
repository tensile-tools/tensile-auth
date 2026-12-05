'use client'

import { createAuthClient } from '@tensile-tools/auth-client'
import { useState } from 'react'

export default function StepUp() {
  const [message, setMessage] = useState('')
  return (
    <main>
      <h1>Confirm it&apos;s you</h1>
      <button onClick={async () => {
        const r = await createAuthClient().stepUp()
        const n = new URLSearchParams(location.search).get('next') ?? '/'
        if (r.outcome === 'ok') location.href = n.startsWith('/') && !n.startsWith('//') ? n : '/'
        else setMessage(r.outcome)
      }}>Confirm with a passkey</button>
      <p role="status">{message}</p>
    </main>
  )
}
