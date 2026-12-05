'use client'

import { createAuthClient, type Outcome } from '@tensile-tools/auth-client'
import { useState } from 'react'

function next(): string {
  const n = new URLSearchParams(location.search).get('next') ?? '/'
  // Only same-site paths, never //host or a full URL.
  return n.startsWith('/') && !n.startsWith('//') ? n : '/'
}

export default function SignIn() {
  const [name, setName] = useState('')
  const [message, setMessage] = useState('')
  const done = (r: Outcome) => {
    if (r.outcome === 'ok') location.href = next()
    else setMessage(r.outcome === 'problem' ? `${r.problem.title}. ${r.problem.fix ?? ''}` : r.outcome)
  }
  return (
    <main>
      <h1>Sign in</h1>
      <button onClick={async () => done(await createAuthClient().signIn())}>Sign in with a passkey</button>
      <form onSubmit={async e => { e.preventDefault(); done(await createAuthClient().signUp({ name })) }}>
        <label>Name <input value={name} onChange={e => setName(e.target.value)} required /></label>
        <button type="submit">Create an account</button>
      </form>
      <p role="status">{message}</p>
    </main>
  )
}
