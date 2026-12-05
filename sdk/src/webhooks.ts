// Standard Webhooks verification (https://www.standardwebhooks.com/):
// HMAC-SHA256 over the ID, timestamp, and body, with Web Crypto only.

import { BodyTooLargeError, maxBody, readBytes } from './body.ts'

/** A verified webhook or hook. */
export interface WebhookEvent<T = Record<string, unknown>> {
  /** The `webhook-id`, the same on every delivery of one event. Use it to drop duplicates. */
  id: string
  /** When the server signed it. */
  timestamp: Date
  /** The event type, for example `user.created` or `sign_up`. */
  type: string
  /** The parsed body. */
  payload: T
}

/** Options of `verifyWebhook`. */
export interface WebhookOptions {
  /** The signing secret, `whsec_…` followed by base64, or several while one rotates. */
  secret: string | string[]
  /** The most a timestamp may differ from now, in seconds. Defaults to 300. */
  toleranceSeconds?: number
  /** The current time, for tests. */
  now?: () => Date
}

/** Why a webhook was refused. Answer it with 400 and don't act on it. */
export class WebhookError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'WebhookError'
  }
}


/**
 * Checks a request's Standard Webhooks signature against each secret and
 * returns its event. It refuses a missing or wrong signature, and a
 * timestamp more than `toleranceSeconds` from now in either direction.
 */
export async function verifyWebhook(request: Request, o: WebhookOptions): Promise<WebhookEvent> {
  const id = request.headers.get('webhook-id')
  const ts = request.headers.get('webhook-timestamp')
  const sigs = request.headers.get('webhook-signature')
  if (!id || !ts || !sigs) throw new WebhookError('webhook: missing webhook-id, webhook-timestamp, or webhook-signature')
  if (!/^\d{1,12}$/.test(ts)) throw new WebhookError('webhook: webhook-timestamp is not a number of seconds')
  const now = Math.floor((o.now?.() ?? new Date()).getTime() / 1000)
  const tolerance = o.toleranceSeconds ?? 300
  if (Math.abs(now - Number(ts)) > tolerance) throw new WebhookError('webhook: the timestamp is too old or in the future')

  // The body is read only after the headers pass, at most 1 MiB of it,
  // and the signature is checked over its exact bytes.
  let raw: Uint8Array<ArrayBuffer>
  try {
    raw = await readBytes(request, maxBody)
  } catch (err) {
    if (err instanceof BodyTooLargeError) throw new WebhookError('webhook: the body is larger than 1 MiB')
    throw new WebhookError('webhook: the body could not be read')
  }
  const prefix = new TextEncoder().encode(`${id}.${ts}.`)
  const signed = new Uint8Array(prefix.byteLength + raw.byteLength)
  signed.set(prefix)
  signed.set(raw, prefix.byteLength)
  const offered = sigs.split(' ').flatMap(s => {
    const [version, value] = s.split(',', 2)
    return version === 'v1' && value ? [decodeBase64(value)] : []
  }).filter((b): b is Uint8Array<ArrayBuffer> => b !== undefined)

  let ok = false
  for (const secret of Array.isArray(o.secret) ? o.secret : [o.secret]) {
    const want = await sign(secret, signed)
    for (const got of offered) ok = equal(want, got) || ok
  }
  if (!ok) throw new WebhookError('webhook: no signature matches')

  let payload: Record<string, unknown>
  try {
    payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw)) as Record<string, unknown>
  } catch {
    throw new WebhookError('webhook: the body is not JSON')
  }
  return { id, timestamp: new Date(Number(ts) * 1000), type: String(payload.type ?? ''), payload }
}

/** The answer to a hook: `{allow, user_id?}` to `sign_up`, `{scopes}` to `session_scopes`. */
export type HookAnswer = { allow: boolean; user_id?: string } | { scopes: string[] }

/** Options of `answerHook`. */
export interface HookAnswerOptions {
  /** The signing secret, or several while one rotates: the answer carries a signature for each. */
  secret: string | string[]
  /** The current time, for tests. */
  now?: () => Date
}

/**
 * Answers a hook. The server reads an answer only when it is signed for
 * the hook's own `webhook-id`, with a timestamp within 5 minutes and a
 * live secret, so a recorded answer can't be replayed for another
 * sign-up. Pass the event that `verifyWebhook` returned.
 */
export async function answerHook(event: Pick<WebhookEvent, 'id'>, answer: HookAnswer, o: HookAnswerOptions): Promise<Response> {
  if (!event.id) throw new TypeError('webhook: answer a hook with the event verifyWebhook returned, which carries its webhook-id')
  const body = JSON.stringify(answer)
  const ts = String(Math.floor((o.now?.() ?? new Date()).getTime() / 1000))
  const data = new TextEncoder().encode(`${event.id}.${ts}.${body}`)
  const sigs: string[] = []
  for (const secret of Array.isArray(o.secret) ? o.secret : [o.secret]) sigs.push(`v1,${encodeBase64(await sign(secret, data))}`)
  if (!sigs.length) throw new TypeError('webhook: answerHook needs a secret')
  return new Response(body, {
    headers: {
      'content-type': 'application/json', 'cache-control': 'no-store',
      'webhook-id': event.id, 'webhook-timestamp': ts, 'webhook-signature': sigs.join(' '),
    },
  })
}

/** Signs a body as the server does, for tests: returns the three `webhook-*` headers. */
export async function signWebhook(secret: string, id: string, timestamp: Date, body: string): Promise<Record<string, string>> {
  const ts = String(Math.floor(timestamp.getTime() / 1000))
  const sig = await sign(secret, new TextEncoder().encode(`${id}.${ts}.${body}`))
  return { 'webhook-id': id, 'webhook-timestamp': ts, 'webhook-signature': `v1,${encodeBase64(sig)}` }
}

async function sign(secret: string, data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const raw = decodeBase64(secret.startsWith('whsec_') ? secret.slice(6) : secret)
  if (!raw || raw.length < 16) throw new TypeError('webhook: the secret must be whsec_ followed by at least 16 bytes of base64')
  const key = await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, data))
}

// equal compares in time that depends only on the lengths.
function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let d = 0
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]
  return d === 0
}

function decodeBase64(s: string): Uint8Array<ArrayBuffer> | undefined {
  try {
    const bin = atob(s)
    return Uint8Array.from(bin, c => c.charCodeAt(0))
  } catch {
    return undefined
  }
}

function encodeBase64(b: Uint8Array): string {
  let bin = ''
  for (const x of b) bin += String.fromCharCode(x)
  return btoa(bin)
}
