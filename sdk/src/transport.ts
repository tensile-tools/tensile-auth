// Transport safety: which server URLs the SDK talks to.

/**
 * Parses and checks the server URL. `http://` is allowed only for
 * loopback hosts, private addresses, and single-label names such as
 * `tensile-auth` on a Compose network.
 */
export function serverURL(raw: string): URL {
  let u: URL
  try {
    u = new URL(raw)
  } catch {
    throw new TypeError(`tensile: url ${JSON.stringify(raw)} isn't a URL`)
  }
  if (u.username || u.password) throw new TypeError('tensile: url must not hold credentials')
  if (u.protocol === 'https:') return u
  if (u.protocol !== 'http:') throw new TypeError(`tensile: url must be https:// or http://, not ${u.protocol}`)
  if (!plainHTTPAllowed(u.hostname)) {
    throw new TypeError(`tensile: url ${u.origin} uses http:// on a public host; use https://, or a loopback, private, or single-label host`)
  }
  return u
}

function plainHTTPAllowed(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase()
  if (h === 'localhost' || h.endsWith('.localhost')) return true
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h)
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])]
    return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
  }
  if (h.includes(':')) {
    return h === '::1' || /^f[cd][0-9a-f]{2}:/.test(h) || /^fe[89ab][0-9a-f]:/.test(h)
  }
  return !h.includes('.')
}
