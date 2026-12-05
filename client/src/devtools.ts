// The developer panel: a small box in the page that shows the session and
// offers development-only actions. It works only against a server with
// auth.WithDevTools, which refuses to start outside localhost.

import type { AuthClient } from './client.ts'

export interface DevToolsOptions {
  /** Where authhttp.DevTools is mounted. Default `/auth/dev`. */
  endpoint?: string
}

/**
 * Mounts the developer panel and returns a function that removes it. It
 * shows the principal, its assurance, methods, and freshness, and buttons
 * to make the session stale or switch to recovery mode, so step-up and
 * recovery screens can be tried in seconds.
 */
export function mountDevTools(client: AuthClient, opts: DevToolsOptions = {}): () => void {
  const endpoint = opts.endpoint ?? '/auth/dev'
  const box = document.createElement('details')
  box.setAttribute('style', 'position:fixed;bottom:12px;right:12px;z-index:2147483647;max-width:360px;' +
    'font:12px/1.4 ui-monospace,monospace;background:#111;color:#eee;border-radius:8px;padding:8px 12px;opacity:.95')
  const summary = document.createElement('summary')
  summary.textContent = 'auth dev tools'
  const state = document.createElement('pre')
  state.setAttribute('style', 'white-space:pre-wrap;margin:8px 0')
  const actions = document.createElement('div')
  box.append(summary, state, actions)

  const show = async (res: Response) => {
    state.textContent = res.ok ? JSON.stringify(await res.json(), null, 2) : `${res.status} ${res.statusText}`
    const fresh = client.freshUntil
    if (fresh) state.textContent += `\nfresh until ${fresh.toLocaleTimeString()}`
  }
  const button = (label: string, path: string) => {
    const b = document.createElement('button')
    b.textContent = label
    b.setAttribute('style', 'margin:0 6px 0 0;font:inherit')
    b.onclick = async () => show(await fetch(endpoint + path, { method: 'POST', credentials: 'same-origin' }))
    actions.append(b)
  }
  button('Make stale', '/stale')
  button('Recovery mode', '/recovery')
  const refresh = async () => show(await fetch(endpoint + '/state', { credentials: 'same-origin' }))
  const off = client.onSessionChange(() => { void refresh() })
  void refresh()
  document.body.append(box)
  return () => {
    off()
    box.remove()
  }
}
