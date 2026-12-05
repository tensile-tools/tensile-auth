// The proxy: a Fetch API handler that forwards the browser routes to the
// server, so sessions stay in __Host- cookies on the app's own origin.

import { maxBody } from './body.ts'
import { serverURL } from './transport.ts'
import { problem, problemResponse, unavailable } from './problem.ts'

/** Which optional route groups the proxy forwards. `/auth/` is always on. */
export interface ProxyRoutes {
  /** `/admin/`: the admin API. */
  admin?: boolean
  /** `/login/oauth/`: the OAuth provider. */
  oauth?: boolean
  /** `/login/device/`: the device authorization grant. */
  device?: boolean
  /** `/.well-known/`: OpenID and OAuth metadata. */
  wellKnown?: boolean
}

/** Options of `createProxy`. */
export interface ProxyOptions extends ProxyRoutes {
  url: string
  appKey: string
  /** How long the server may take to answer, in milliseconds. Defaults to 30,000. */
  timeoutMs?: number
  /**
   * How long the server may take to answer `/auth/claims/`, in
   * milliseconds. A claim long-polls for up to 60 seconds, so it defaults
   * to 65,000.
   */
  claimTimeoutMs?: number
  /** Replaces `fetch`, for tests. */
  fetch?: typeof globalThis.fetch
}

/** Per-request facts that only the framework knows. */
export interface ProxyContext {
  /** The client's address, as the framework reports it. Sent as `Tensile-Client-IP`. */
  clientIp?: string
}

/** A Fetch API handler. */
export type ProxyHandler = (request: Request, context?: ProxyContext) => Promise<Response>

/** The library's cookies: the only ones the proxy forwards, in either direction. */
export const libraryCookies: ReadonlySet<string> = new Set(['__Host-session', '__Host-pending', '__Host-signup', '__Host-known', '__Host-reset'])

/** The largest request body the proxy forwards: 1 MiB. */
export const maxRequestBody = maxBody

const requestHeaders = new Set([
  'origin', 'sec-fetch-site', 'sec-fetch-mode', 'user-agent', 'content-type', 'accept', 'authorization', 'dpop',
  // DBSC sends its session ID with the Sec- prefix.
  'sec-secure-session-id',
])

const responseHeaders = new Set([
  'cache-control', 'www-authenticate', 'retry-after', 'tensile-auth-fresh-until', 'tensile-auth-assurance',
  'content-type', 'location',
  // Security headers of the pages the server serves, which dropping would weaken.
  'content-security-policy', 'x-content-type-options', 'x-frame-options', 'referrer-policy',
])

const secureSession = /^secure-session-/

/** The path prefixes the proxy forwards for `routes`. */
export function proxyPrefixes(routes: ProxyRoutes = {}): string[] {
  const p = ['/auth/']
  if (routes.admin) p.push('/admin/')
  if (routes.oauth) p.push('/login/oauth/')
  if (routes.device) p.push('/login/device/')
  if (routes.wellKnown) p.push('/.well-known/')
  return p
}

/**
 * Reports whether the proxy forwards `pathname`, which must be the raw,
 * still-encoded path. Encoded dots, slashes, and backslashes, and empty
 * segments, are refused, so no path reaches a route outside the prefixes
 * after the server decodes it.
 */
export function isProxied(pathname: string, routes: ProxyRoutes = {}): boolean {
  if (/%2e|%2f|%5c|\\|\/\//i.test(pathname)) return false
  if (pathname.split('/').some(s => s === '.' || s === '..')) return false
  return proxyPrefixes(routes).some(p => pathname.startsWith(p))
}

/** Keeps only the library's cookies in a `Cookie` header. */
export function filterCookieHeader(header: string | null): string | undefined {
  if (!header) return undefined
  const kept = header.split(';').map(s => s.trim()).filter(s => libraryCookies.has(s.slice(0, s.indexOf('='))))
  return kept.length ? kept.join('; ') : undefined
}

/** Reports whether a `Set-Cookie` value sets one of the library's cookies. */
export function isLibrarySetCookie(value: string): boolean {
  return libraryCookies.has(value.slice(0, value.indexOf('=')).trim())
}

/**
 * Creates the proxy. It forwards allowlisted paths with the library's
 * cookies and a fixed set of headers, adds the app key and the client's
 * address, and returns the server's status, body, and allowlisted
 * headers. Any other path answers 404 without reaching the server.
 */
export function createProxy(o: ProxyOptions): ProxyHandler {
  const base = serverURL(o.url)
  const fetchFn = o.fetch ?? globalThis.fetch.bind(globalThis)
  const timeoutMs = o.timeoutMs ?? 30_000
  const claimTimeoutMs = o.claimTimeoutMs ?? 65_000
  const notFound = () => problemResponse(problem(404, 'not_found', 'Not found'))

  return async (req, ctx = {}) => {
    const incoming = new URL(req.url)
    if (!isProxied(incoming.pathname, o)) return notFound()

    const headers = new Headers()
    req.headers.forEach((v, k) => {
      if (requestHeaders.has(k) || secureSession.test(k)) headers.set(k, v)
    })
    const cookie = filterCookieHeader(req.headers.get('cookie'))
    if (cookie) headers.set('cookie', cookie)
    headers.set('tensile-app-key', o.appKey)
    if (ctx.clientIp) headers.set('tensile-client-ip', ctx.clientIp)

    let body: ReadableStream<Uint8Array> | undefined
    let tooLarge = false
    if (req.method !== 'GET' && req.method !== 'HEAD' && req.body) {
      const declared = Number(req.headers.get('content-length'))
      if (declared > maxRequestBody) return problemResponse(problem(413, 'body_too_large', 'The request is too large'))
      let seen = 0
      body = req.body.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
        transform(chunk, c) {
          seen += chunk.byteLength
          if (seen > maxRequestBody) {
            tooLarge = true
            c.error(new RangeError('request body is larger than 1 MiB'))
            return
          }
          c.enqueue(chunk)
        },
      }))
    }

    const target = new URL(incoming.pathname + incoming.search, base)
    let res: Response
    try {
      res = await fetchFn(target, {
        method: req.method,
        headers,
        body,
        redirect: 'manual',
        signal: AbortSignal.timeout(incoming.pathname.startsWith('/auth/claims/') ? claimTimeoutMs : timeoutMs),
        ...(body ? { duplex: 'half' } : {}),
      } as RequestInit)
    } catch {
      if (tooLarge) return problemResponse(problem(413, 'body_too_large', 'The request is too large'))
      return problemResponse(unavailable)
    }
    if (tooLarge) {
      await res.body?.cancel()
      return problemResponse(problem(413, 'body_too_large', 'The request is too large'))
    }

    const out = new Headers()
    res.headers.forEach((v, k) => {
      if (k !== 'set-cookie' && (responseHeaders.has(k) || secureSession.test(k))) out.set(k, v)
    })
    for (const c of res.headers.getSetCookie()) if (isLibrarySetCookie(c)) out.append('set-cookie', c)
    const empty = req.method === 'HEAD' || res.status === 204 || res.status === 304
    return new Response(empty ? null : res.body, { status: res.status, statusText: res.statusText, headers: out })
  }
}
