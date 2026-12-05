// The opt-in cache of /v1/check answers, and the event stream that keeps
// it honest. It follows the rules of cachestore with pgstore.Watch
// (invariants 20 and 21): it serves nothing unless GET /v1/events/stream
// is connected, clears itself on every event, and serves only allowed
// answers, for at most 30 seconds.

import type { CheckRequest, CheckResult, Credential } from './api.ts'

/** Options of the cache. */
export interface CacheOptions {
  /** How long an allowed answer may be served, in milliseconds. At most and by default 30,000. */
  ttlMs?: number
  /** How many answers to hold. Defaults to 10,000; the oldest goes first. */
  maxEntries?: number
}

/** What a cache reports about itself. */
export interface CacheState {
  /** True while the event stream is connected and has sent `ready`. */
  readonly active: boolean
  /** How many answers it holds. */
  readonly size: number
}

/** The longest an answer is served: 30 seconds. */
export const maxCacheTtlMs = 30_000

type Allowed = Extract<CheckResult, { allowed: true }>

/**
 * Holds allowed check answers by the SHA-256 of their credential and the
 * facts the answer depends on. It never holds the credential itself.
 */
export class CheckCache implements CacheState {
  readonly #ttl: number
  readonly #max: number
  readonly #entries = new Map<string, { result: Allowed; expires: number }>()
  #active = false
  #generation = 0

  constructor(o: CacheOptions = {}) {
    this.#ttl = Math.min(o.ttlMs ?? maxCacheTtlMs, maxCacheTtlMs)
    this.#max = o.maxEntries ?? 10_000
    if (!(this.#ttl > 0) || !(this.#max > 0)) throw new RangeError('tensile: cache ttlMs and maxEntries must be positive')
  }

  get active(): boolean {
    return this.#active
  }

  get size(): number {
    return this.#entries.size
  }

  /** The stream sent `ready`: clear what may be stale, then serve. */
  activate(): void {
    this.#entries.clear()
    this.#active = true
  }

  /** The stream dropped: serve nothing until the next `ready`. */
  deactivate(): void {
    this.#active = false
    this.#entries.clear()
  }

  /** The stream sent `invalidate`: drop everything. */
  clear(): void {
    this.#entries.clear()
  }

  /** Returns a fresh allowed answer for `key`, or `undefined`. */
  get(key: string): Allowed | undefined {
    if (!this.#active) return undefined
    const e = this.#entries.get(key)
    if (!e) return undefined
    if (e.expires <= Date.now()) {
      this.#entries.delete(key)
      return undefined
    }
    return structuredClone(e.result)
  }

  /**
   * Holds an answer, if it may be held: only an allowed answer that sets
   * no cookie, until 30 seconds pass or the session expires, whichever
   * comes first. `generation` is the cache's generation when the call
   * began, so an answer that raced an invalidation is dropped.
   */
  set(key: string, result: CheckResult, generation: number): void {
    if (!this.#active || generation !== this.#generation || !result.allowed || result.set_cookies.length) return
    const expires = Math.min(Date.now() + this.#ttl, Date.parse(result.principal.expires_at))
    if (!(expires > Date.now())) return
    if (this.#entries.size >= this.#max) this.#entries.delete(this.#entries.keys().next().value!)
    this.#entries.set(key, { result: structuredClone(result), expires })
  }

  /** Counts invalidations, so a call can tell whether one happened while it ran. */
  get generation(): number {
    return this.#generation
  }

  /** Marks an invalidation: answers fetched before it are never held. */
  bump(): void {
    this.#generation++
  }
}

/**
 * Returns the cache key of a check, or `undefined` when the check must
 * never be cached: a DPoP request, an approval, or a need with freshness
 * or assurance.
 */
export async function cacheKey(body: CheckRequest): Promise<string | undefined> {
  const c: Credential = body.credential
  if (c.dpop || (c.authorization && /^dpop\s/i.test(c.authorization))) return undefined
  if (body.approval) return undefined
  const n = body.need
  if (n && (n.within_seconds !== undefined || n.assurance)) return undefined
  const r = body.request
  let origin: string
  try {
    origin = new URL(r.url).origin
  } catch {
    return undefined
  }
  // The answer depends on the credential, the need, the resource, the
  // app's origin, and, for a cookie, the method and the browser's
  // cross-origin headers. The path and the client's address don't change
  // it.
  const facts = JSON.stringify([
    (r.method ?? 'GET').toUpperCase(), origin, r.origin ?? '', r.sec_fetch_site ?? '', body.resource ?? '',
    n ? [n.action, n.human ?? false, [...(n.scopes ?? [])].sort(), n.approval_ttl_seconds ?? 0] : null,
  ])
  return `${await sha256(c.cookie ? `cookie ${c.cookie}` : `authorization ${c.authorization}`)}:${await sha256(facts)}`
}

async function sha256(s: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))
  let hex = ''
  for (const b of d) hex += b.toString(16).padStart(2, '0')
  return hex
}

/** Options of `watchEvents`. */
export interface WatchOptions {
  url: URL
  headers: Record<string, string>
  fetch: typeof globalThis.fetch
  cache: CheckCache
  warn: (message: string) => void
  /** How long the stream may stay silent before it counts as dropped. The server sends a comment every 15 seconds. Defaults to 45,000. */
  idleMs?: number
}

/**
 * Holds GET /v1/events/stream for the cache: `ready` turns the cache on,
 * `invalidate` clears it, and a stream that ends, fails, or stays silent
 * turns it off until the next `ready`. It reconnects with backoff, from 1
 * second to 30. Returns a function that stops it.
 */
export function watchEvents(o: WatchOptions): () => void {
  let stopped = false
  let current: AbortController | undefined
  let wake: (() => void) | undefined
  let delay = 1000
  let warned = false
  const idleMs = o.idleMs ?? 45_000

  const down = () => {
    o.cache.bump()
    o.cache.deactivate()
  }

  async function once(): Promise<void> {
    const ac = new AbortController()
    current = ac
    let idle: ReturnType<typeof setTimeout> | undefined
    const touch = () => {
      clearTimeout(idle)
      idle = setTimeout(() => ac.abort(new Error('the event stream went silent')), idleMs)
    }
    try {
      touch()
      const res = await o.fetch(o.url, { headers: { ...o.headers, accept: 'text/event-stream' }, signal: ac.signal, redirect: 'manual' })
      if (res.status !== 200 || !res.body) {
        await res.body?.cancel()
        const retry = Number(res.headers.get('retry-after'))
        if (retry > 0) delay = Math.max(delay, retry * 1000)
        if (!warned) {
          warned = true
          o.warn(`tensile: the event stream answered ${res.status}; the cache stays off until it connects`)
        }
        return
      }
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader()
      // Cancel the read itself on abort, for a fetch that stops watching
      // its signal once the headers arrive.
      ac.signal.addEventListener('abort', () => void reader.cancel(ac.signal.reason).catch(() => {}), { once: true })
      let buf = ''
      let event = 'message'
      for (;;) {
        const { value, done } = await reader.read()
        if (done) return
        touch()
        buf += value
        let i: number
        while ((i = buf.search(/\r?\n/)) >= 0) {
          const line = buf.slice(0, i)
          buf = buf.slice(i + (buf[i] === '\r' ? 2 : 1))
          if (line === '') {
            if (event === 'ready') {
              o.cache.bump()
              o.cache.activate()
              delay = 1000
              warned = false
            } else if (event === 'invalidate') {
              o.cache.bump()
              o.cache.clear()
            }
            event = 'message'
          } else if (line.startsWith('event:')) {
            event = line.slice(6).trim()
          }
        }
      }
    } catch {
      // Any failure turns the cache off below.
    } finally {
      clearTimeout(idle)
      down()
    }
  }

  void (async () => {
    while (!stopped) {
      await once()
      if (stopped) break
      const wait = delay * (0.8 + Math.random() * 0.4)
      delay = Math.min(delay * 2, 30_000)
      await new Promise<void>(resolve => {
        const t = setTimeout(resolve, wait)
        wake = () => { clearTimeout(t); resolve() }
      })
    }
  })()

  return () => {
    stopped = true
    current?.abort()
    wake?.()
    down()
  }
}
