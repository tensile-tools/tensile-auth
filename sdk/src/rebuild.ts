// Rebuilding the request a Server Component or Server Action serves.
//
// Next.js gives them the request's headers, but not its method or URL.
// The check must know the method: cross-origin protection applies to
// unsafe methods only, and a Server Action is a POST. So a rebuilt request
// is unsafe (POST) unless `gate` in proxy.ts, which sees the real request,
// attests its method. The attestation carries a random token that lives
// only in this process, so a client can't forge it.

/** The header `gate` sets with the page's path and query. */
export const pathHeader = 'x-tensile-path'

/** The header `gate` sets with the request's method and this process's token. */
export const methodHeader = 'x-tensile-method'

const tokenKey = Symbol.for('tensile.auth.gate-token')

// gateToken is shared by every copy of this module in the process, so
// proxy.ts and the pages, which Next.js bundles apart, agree on it.
function gateToken(): string {
  const g = globalThis as unknown as Record<symbol, string | undefined>
  return (g[tokenKey] ??= crypto.randomUUID())
}

/** The value of `methodHeader` that attests `method`. */
export function attestMethod(method: string): string {
  return `${method.toUpperCase()} ${gateToken()}`
}

/**
 * The method of the request behind `h`: the attested one when `gate` set
 * a valid attestation, and otherwise POST, because without it a page
 * render can't be told from a Server Action or a form post.
 */
export function methodOf(h: Headers): string {
  const attested = h.get(methodHeader)
  if (attested && !h.has('next-action')) {
    const [method, token] = attested.split(' ')
    if (token === gateToken() && /^[A-Z]+$/.test(method)) return method
  }
  return 'POST'
}

/**
 * Rebuilds the request from its headers: the method from `methodOf`, the
 * path from `pathHeader`, and the origin from `appUrl` or the `Host`
 * header. Its headers keep `Origin` and `Sec-Fetch-Site`, so the check
 * applies cross-origin protection to it.
 */
export function rebuildRequest(h: Headers, appUrl?: string): Request {
  const path = h.get(pathHeader)
  const origin = appUrl ?? `${h.get('x-forwarded-proto')?.split(',')[0] ?? 'http'}://${h.get('x-forwarded-host') ?? h.get('host')}`
  return new Request(sameOriginURL(path, origin), { method: methodOf(h), headers: h })
}

// The URL of path on origin, or of "/" when path isn't a plain path on
// origin. URL parsing reads "\" as "/" and drops tabs and newlines, so
// "/\evil.example" would otherwise resolve to another host.
function sameOriginURL(path: string | null, origin: string): URL {
  const base = new URL('/', origin)
  if (!path?.startsWith('/') || /[\u0000-\u001f\u007f\\]/.test(path)) return base
  const u = new URL(path, base)
  return u.origin === base.origin ? u : base
}
