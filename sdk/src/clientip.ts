// The client's address, for rate limits and the audit log.
//
// Anyone who connects to the app directly can send X-Forwarded-For and
// X-Real-IP. The adapters read one of them only when the app names it in
// trustProxy and, where the socket's address is known, only when that
// address is in trustedProxies, as authhttp.WithClientIP does. Otherwise
// they use the socket's address where the framework exposes it, and send
// none where it doesn't.

/**
 * Which forwarded header to read for the client's address:
 *
 * - `false` or unset: none. The adapter uses the socket's address, or none.
 * - `{ header: 'x-forwarded-for', hops: n }`: the `n`th `X-Forwarded-For`
 *   entry from the right, for `n` proxies in a chain.
 * - `{ header: 'x-real-ip' }`: `X-Real-IP`, for a proxy that sets it.
 * - `true`: shorthand for `x-forwarded-for` with 1 hop.
 * - A number `n`: shorthand for `x-forwarded-for` with `n` hops.
 *
 * The adapter reads only the header named, and never falls back to the
 * other one.
 */
export type TrustProxy =
  | boolean
  | number
  | { header: 'x-forwarded-for'; hops: number }
  | { header: 'x-real-ip' }

/** The options that decide where the client's address comes from. */
export interface ClientIpOptions {
  trustProxy?: TrustProxy
  /**
   * The proxies' own addresses, as CIDRs such as `10.0.0.0/8` or
   * `fd00::/8`. Where the socket's address is known, the adapter reads the
   * `trustProxy` header only when the socket's address is in one of these.
   * Defaults to none, so `trustProxy` alone reads headers only where the
   * runtime exposes no socket address.
   */
  trustedProxies?: readonly string[]
}

/** The connection a request came over: `undefined` when the runtime exposes no socket address. */
export type Peer = { address: string | undefined } | undefined

type Rule = { header: 'x-forwarded-for'; hops: number } | { header: 'x-real-ip' }
type Addr = { v6: boolean; n: bigint }
type Prefix = Addr & { bits: number }

/**
 * Returns the function that reads the client's address from a request's
 * headers and its peer. It throws when `trustProxy` or `trustedProxies` is
 * malformed, so a bad configuration fails at startup.
 */
export function clientIpReader(options: ClientIpOptions): (h: Headers, peer: Peer) => string | undefined {
  const rule = parseRule(options.trustProxy)
  const trusted = (options.trustedProxies ?? []).map(parsePrefix)
  const isTrusted = (a: Addr) => trusted.some(p => contains(p, a))

  return (h, peer) => {
    const socket = peer ? parseIp(peer.address) : undefined
    const fallback = socket ? peer!.address!.trim() : undefined
    if (!rule) return fallback
    if (peer && (!socket || !isTrusted(socket.addr))) return fallback
    if (rule.header === 'x-real-ip') return ipOrUndefined(h.get('x-real-ip')) ?? fallback
    return forwardedFor(h.get('x-forwarded-for'), rule.hops, trusted.length ? isTrusted : undefined) ?? fallback
  }
}

// forwardedFor walks X-Forwarded-For from the right for up to hops
// entries, as authhttp's forwardedFor does: it stops at an entry it can't
// parse, and, when trusted proxies are set, at the first entry outside
// them. It returns the last entry it read.
function forwardedFor(xff: string | null, hops: number, isTrusted: ((a: Addr) => boolean) | undefined): string | undefined {
  if (xff === null) return undefined
  const entries = xff.split(',').map(s => s.trim())
  let out: string | undefined
  for (let i = 0; i < hops && i < entries.length; i++) {
    const hop = parseIp(entries[entries.length - 1 - i])
    if (!hop) return out
    out = hop.text
    if (isTrusted && !isTrusted(hop.addr)) return out
  }
  return out
}

function parseRule(t: TrustProxy | undefined): Rule | undefined {
  if (t === undefined || t === false) return undefined
  if (t === true) return { header: 'x-forwarded-for', hops: 1 }
  if (typeof t === 'number') return { header: 'x-forwarded-for', hops: hopsOf(t) }
  if (t.header === 'x-real-ip') return { header: 'x-real-ip' }
  if (t.header === 'x-forwarded-for') return { header: 'x-forwarded-for', hops: hopsOf(t.hops) }
  throw new TypeError(`trustProxy: unknown header ${JSON.stringify((t as { header: unknown }).header)}`)
}

function hopsOf(n: number): number {
  if (!Number.isInteger(n) || n < 1) throw new TypeError(`trustProxy: hops must be a positive integer, got ${n}`)
  return n
}

/** Returns `s` when it is an IPv4 or IPv6 address, and `undefined` otherwise. */
export function ipOrUndefined(s: string | null | undefined): string | undefined {
  return parseIp(s)?.text
}

function parseIp(s: string | null | undefined): { text: string; addr: Addr } | undefined {
  if (!s) return undefined
  let text = s.trim()
  if (text.startsWith('[') && text.endsWith(']')) text = text.slice(1, -1)
  const addr = text.includes(':') ? parse6(text) : parse4(text)
  return addr ? { text, addr: unmap(addr) } : undefined
}

function parse4(s: string): Addr | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s)
  if (!m) return undefined
  let n = 0n
  for (const part of m.slice(1)) {
    const v = Number(part)
    if (v > 255) return undefined
    n = (n << 8n) | BigInt(v)
  }
  return { v6: false, n }
}

function parse6(s: string): Addr | undefined {
  if (s.length > 45 || !/^[0-9a-f:.]+$/i.test(s)) return undefined
  const halves = s.split('::')
  if (halves.length > 2) return undefined
  const groups = (part: string): bigint[] | undefined => {
    if (part === '') return []
    const out: bigint[] = []
    const parts = part.split(':')
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i]
      if (i === parts.length - 1 && p.includes('.')) {
        const v4 = parse4(p)
        if (!v4) return undefined
        out.push(v4.n >> 16n, v4.n & 0xffffn)
      } else if (/^[0-9a-f]{1,4}$/i.test(p)) {
        out.push(BigInt(parseInt(p, 16)))
      } else {
        return undefined
      }
    }
    return out
  }
  const head = groups(halves[0])
  const tail = halves.length === 2 ? groups(halves[1]) : []
  if (!head || !tail) return undefined
  const missing = 8 - head.length - tail.length
  if (halves.length === 2 ? missing < 1 : missing !== 0) return undefined
  let n = 0n
  for (const g of [...head, ...Array<bigint>(missing).fill(0n), ...tail]) n = (n << 16n) | g
  return { v6: true, n }
}

// unmap turns an IPv4-mapped IPv6 address, ::ffff:a.b.c.d, into IPv4.
function unmap(a: Addr): Addr {
  return a.v6 && a.n >> 32n === 0xffffn ? { v6: false, n: a.n & 0xffffffffn } : a
}

function parsePrefix(cidr: string): Prefix {
  const [ip, bits, extra] = cidr.split('/')
  const a = parseIp(ip)?.addr
  const max = a?.v6 ? 128 : 32
  const b = bits === undefined ? max : /^\d{1,3}$/.test(bits) ? Number(bits) : NaN
  if (!a || extra !== undefined || !(b >= 0 && b <= max)) throw new TypeError(`trustedProxies: ${JSON.stringify(cidr)} is not a CIDR`)
  return { ...a, bits: b }
}

function contains(p: Prefix, a: Addr): boolean {
  if (p.v6 !== a.v6) return false
  const shift = BigInt((p.v6 ? 128 : 32) - p.bits)
  return a.n >> shift === p.n >> shift
}
