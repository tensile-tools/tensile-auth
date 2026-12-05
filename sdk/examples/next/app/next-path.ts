/**
 * The `next` query parameter when it is a path on this site, and `/`
 * otherwise, so sign-in can't send a person to another site. Browsers
 * drop tabs and newlines and read `\` as `/`, so `/\evil.example` and
 * `/<tab>/evil.example` would reach another host: the path must resolve
 * to this origin and contain no backslash or control character.
 */
export function nextPath(search: string): string {
  const n = new URLSearchParams(search).get('next') ?? '/'
  if (!n.startsWith('/') || /[\u0000-\u001f\u007f\\]/.test(n)) return '/'
  try {
    const u = new URL(n, location.origin)
    return u.origin === location.origin ? u.pathname + u.search + u.hash : '/'
  } catch {
    return '/'
  }
}
