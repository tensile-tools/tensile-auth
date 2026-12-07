/** A path prefix or pattern in `gate`'s `matcher` or `public`. */
export type PathRule = string | RegExp

/** Paths gate never checks: the proxied browser routes and Next.js's own files. */
const always = ['/auth/', '/_next/']

/**
 * Whether path matches rule. A string is a path prefix that ends at a
 * segment boundary, so `/settings` matches `/settings` and
 * `/settings/keys` but not `/settings-old`. `/` is the home page only:
 * as a prefix it would match every path. A RegExp is tested against
 * the path.
 */
export function matches(path: string, rule: PathRule): boolean {
  if (typeof rule !== 'string') return rule.test(path)
  if (rule === '/') return path === '/'
  const base = rule.endsWith('/') ? rule.slice(0, -1) : rule
  return path === base || path.startsWith(base + '/')
}

/**
 * Whether gate checks a session for path. The pages a signed-out visitor
 * is sent to, `open` (the sign-in and step-up pages), the paths in
 * `publicPaths`, the proxied routes under `/auth/`, and Next.js's files
 * under `/_next/` never are, so no matcher can send the sign-in page to
 * itself. Otherwise a path is gated when it matches `matcher`, or, with
 * no matcher, always.
 */
export function gatedPath(path: string, matcher: PathRule[] | undefined, open: string[], publicPaths: PathRule[] = []): boolean {
  if (always.some(p => path.startsWith(p))) return false
  if (open.some(p => matches(path, p)) || publicPaths.some(p => matches(path, p))) return false
  return matcher ? matcher.some(m => matches(path, m)) : true
}
