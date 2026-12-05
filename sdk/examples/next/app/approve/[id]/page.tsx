'use client'

import { readProblem } from '@tensile-tools/auth-client'
import { use, useEffect, useState } from 'react'

type Approval = { id: string; action: { summary: string }; state: string }

type JSONCredential = PublicKeyCredential & { toJSON(): unknown }
type PKCStatic = { parseRequestOptionsFromJSON(o: unknown): PublicKeyCredentialRequestOptions }

export default function Approve({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params)
  const [approval, setApproval] = useState<Approval>()
  const [message, setMessage] = useState('')
  const path = `/auth/approvals/${encodeURIComponent(id)}`

  useEffect(() => {
    void fetch(path).then(async r => r.ok ? setApproval(await r.json()) : setMessage((await readProblem(r)).title))
  }, [path])

  async function approve() {
    const begin = await fetch(`${path}/begin`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
    if (!begin.ok) return setMessage((await readProblem(begin)).title)
    const { publicKey } = await begin.json()
    const options = (PublicKeyCredential as unknown as PKCStatic).parseRequestOptionsFromJSON(publicKey)
    const cred = (await navigator.credentials.get({ publicKey: options })) as JSONCredential | null
    if (!cred) return setMessage('Cancelled')
    const finish = await fetch(`${path}/finish`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(cred.toJSON()) })
    if (!finish.ok) return setMessage((await readProblem(finish)).title)
    // A decision answers only the new state.
    const { state } = (await finish.json()) as { state: string }
    setApproval(a => a && { ...a, state })
  }

  async function deny() {
    const r = await fetch(`${path}/deny`, { method: 'POST' })
    if (!r.ok) return setMessage((await readProblem(r)).title)
    const { state } = (await r.json()) as { state: string }
    setApproval(a => a && { ...a, state })
  }

  if (!approval) return <main><p role="status">{message || 'Loading'}</p></main>
  return (
    <main>
      <h1>Approve this action?</h1>
      <p data-testid="approval-summary">{approval.action.summary}</p>
      <p data-testid="approval-state">{approval.state}</p>
      {approval.state === 'pending' && (
        <>
          <button onClick={approve}>Approve with a passkey</button>
          <button onClick={deny}>Deny</button>
        </>
      )}
      <p role="status">{message}</p>
    </main>
  )
}
