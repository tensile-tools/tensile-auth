/**
 * The `next` query parameter as an absolute URL on this site, and `/`
 * otherwise, so sign-in can't send a person to another site. Browsers
 * drop tabs and newlines and read `\` as `/`, so `/\evil.example` and
 * `/<tab>/evil.example` would reach another host: the path must contain
 * no backslash or control character and must resolve to this origin.
 * Resolving removes dot segments, so `/.//evil.example` resolves to the
 * path `//evil.example`, which a browser reads as another host if a page
 * uses it as a link: a resolved path that starts with `//` is refused,
 * and the result is the full URL rather than the path.
 */
export function nextPath(search: string): string {
  const n = new URLSearchParams(search).get('next') ?? '/'
  if (!n.startsWith('/') || /[\u0000-\u001f\u007f\\]/.test(n)) return '/'
  try {
    const u = new URL(n, location.origin)
    return u.origin === location.origin && !u.pathname.startsWith('//') ? u.href : '/'
  } catch {
    return '/'
  }
}
