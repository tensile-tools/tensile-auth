import { auth } from '@/lib/auth'

// Runs on every page. It redirects signed-out navigations to the pages in
// `matcher` early, carries a rotated session cookie, and tells the pages
// each request's method, so a page render isn't checked as a POST. Pages
// still call auth.require.
export const proxy = auth.gate({ matcher: ['/settings', '/security', '/profile'] })

export const config = { matcher: ['/((?!_next/|auth/|api/|favicon.ico).*)'] }
