// The Next.js adapter, for the App Router on the Node.js runtime.

import { AsyncLocalStorage } from 'node:async_hooks'

import { cookies, headers } from 'next/headers'
import { redirect } from 'next/navigation'
import { NextResponse, type NextRequest } from 'next/server'

import { decide, type ApprovableOptions, type Decision, type Gate } from './adapt.ts'
import { clientIpReader, type TrustProxy } from './clientip.ts'
import {
  createTensile, credentialOf, sessionCookie, waitSeconds, type Action, type Credential, type Need, type Principal, type Subject, type Tensile,
  type TensileOptions,
} from './core.ts'
import { gatedPath, type PathRule } from './gated.ts'
import { ProblemError, stepUpCodes, unauthenticated } from './problem.ts'
import type { ProxyRoutes } from './proxy.ts'
import { attestMethod, methodHeader, pathHeader, rebuildRequest } from './rebuild.ts'

export type { ApprovableOptions } from './adapt.ts'

/** Options of the Next.js adapter. */
export interface NextOptions extends TensileOptions {
  /** The sign-in page. Pages redirect there with `?next=` when signed out. */
  signIn: string
  /** The step-up page. Defaults to `signIn`. Pages redirect there with `?next=` for a step-up challenge. */
  stepUp?: string
  /** The app's public origin, for example `https://app.example.com`. Defaults to the request's `Host` and `X-Forwarded-Proto`. */
  appUrl?: string
  /** The optional route groups the proxy forwards. */
  routes?: ProxyRoutes
  /**
   * The forwarded header to read for the client's address. Next.js
   * doesn't expose the socket's address, so without it the checks send
   * no address, and with it the adapter reads the header on every
   * request. Set it only when the platform overwrites that header, as
   * Vercel does with `X-Forwarded-For` and `X-Real-IP`.
   */
  trustProxy?: TrustProxy
  /**
   * The proxies' own addresses, as CIDRs. With more than 1 hop, the walk
   * along `X-Forwarded-For` stops at the first entry outside these.
   */
  trustedProxies?: readonly string[]
  /** Reads the client's address another way. Overrides `trustProxy`. */
  clientIp?: (h: Headers) => string | undefined
}

/** A route handler. */
export type RouteHandler<C = unknown> = (req: Request, ctx: C) => Response | Promise<Response>

/** The handlers to export from `app/auth/[...path]/route.ts`. */
export interface ProxyRouteHandlers {
  GET: ProxyRoute
  POST: ProxyRoute
  PUT: ProxyRoute
  PATCH: ProxyRoute
  DELETE: ProxyRoute
  HEAD: ProxyRoute
  OPTIONS: ProxyRoute
}

/** A proxy route handler. It ignores Next.js's `{params}`. */
export type ProxyRoute = (req: Request) => Promise<Response>

/** Options of `gate`, for `proxy.ts`. */
export interface GateOptions {
  /**
   * Path prefixes or patterns that need a session, for example
   * `['/settings']`. A prefix ends at a segment boundary, and `'/'` is the
   * home page only. Defaults to every path. The sign-in and step-up pages,
   * the paths in `public`, `/auth/`, and `/_next/` never need one.
   */
  matcher?: PathRule[]
  /** Pages a signed-out visitor may open even with no matcher, such as the sign-up page. */
  public?: PathRule[]
  /** The sign-in page. Defaults to the adapter's `signIn`. */
  signIn?: string
  /**
   * Checks the cookie with the server on each gated navigation, so a
   * rotated cookie reaches the browser even though Server Components
   * can't set cookies. Defaults to true.
   */
  check?: boolean
}

/** The Next.js adapter. */
export interface NextAuth {
  /** The core client. */
  readonly client: Tensile
  /** The proxy: `export const { GET, POST } = auth.proxy` in `app/auth/[...path]/route.ts`. */
  readonly proxy: ProxyRouteHandlers
  /** The signed-in principal, or `undefined`. Works in Server Components, Server Actions, and route handlers. */
  principal(): Promise<Principal | undefined>
  /**
   * The principal, when it meets `need`. Otherwise a page or Server Action
   * redirects to the sign-in or step-up page, and a handler wrapped in
   * `route` answers the problem.
   */
  require(need?: Need): Promise<Principal>
  /** Wraps a route handler so that `require` inside it answers problems, and the server's cookies reach its response. */
  route<C>(handler: RouteHandler<C>): RouteHandler<C>
  /**
   * A route handler that an agent may ask its human to approve, like
   * `authhttp.Approvable`. `options.wait` replaces `approvalWait` for this
   * route; on Vercel, export `maxDuration` of at least that plus 5. The
   * check ends when `req.signal` aborts.
   */
  approvable<C>(need: Need, describe: (req: Request, ctx: C) => Action | Promise<Action>,
    handler: (req: Request, ctx: C & { principal: Principal }) => Response | Promise<Response>, options?: ApprovableOptions): RouteHandler<C>
  /** The current request's credential, for `as`. Throws a 401 `ProblemError` when there is none. */
  subject(): Promise<Credential>
  /** Calls on a person's behalf. */
  as(subject: Credential | Request): Subject
  /** A `proxy.ts` (formerly `middleware.ts`) function that redirects signed-out navigations early. It never replaces `require`. */
  gate(options?: GateOptions): (req: NextRequest) => Promise<NextResponse>
}

interface Scope {
  req: Request
  cookies: string[]
  headers: Record<string, string>
}

export { methodHeader, pathHeader } from './rebuild.ts'

/** Creates the Next.js adapter. */
export function tensile(options: NextOptions): NextAuth {
  const client = createTensile(options)
  const handler = client.proxy(options.routes)
  const scope = new AsyncLocalStorage<Scope>()
  const read = clientIpReader(options)
  const clientIp = options.clientIp ?? ((h: Headers) => read(h, undefined))
  const stepUp = options.stepUp ?? options.signIn

  const proxied: ProxyRoute = req => handler(req, { clientIp: clientIp(req.headers) })

  // current describes the request being served: the route's own request,
  // or one rebuilt from headers() in a Server Component or Server Action.
  async function current(): Promise<{ req: Request; inRoute: Scope | undefined }> {
    const s = scope.getStore()
    if (s) return { req: s.req, inRoute: s }
    const h = new Headers(await headers())
    return { req: rebuildRequest(h, options.appUrl), inRoute: undefined }
  }

  // carry applies a decision's cookies and headers: to the route's response
  // inside `route`, or through cookies() elsewhere. Server Components can't
  // set cookies; `gate` covers them.
  async function carry(d: Decision, inRoute: Scope | undefined): Promise<void> {
    if (d.kind === 'refused') return
    if (inRoute) {
      inRoute.cookies.push(...d.setCookies)
      Object.assign(inRoute.headers, d.headers)
      return
    }
    if (!d.setCookies.length) return
    try {
      const jar = await cookies()
      for (const c of d.setCookies) jar.set(parseSetCookie(c))
    } catch {
      // A Server Component render: cookies are read-only here.
    }
  }

  async function check(gate: Omit<Gate, 'clientIp'>): Promise<{ d: Decision; req: Request; inRoute: Scope | undefined }> {
    const { req, inRoute } = await current()
    const d = await decide(client, req, { ...gate, clientIp: clientIp(req.headers) })
    await carry(d, inRoute)
    return { d, req, inRoute }
  }

  function withNext(page: string, req: Request): string {
    const u = new URL(req.url)
    return `${page}${page.includes('?') ? '&' : '?'}next=${encodeURIComponent(u.pathname + u.search)}`
  }

  async function finish(res: Response, s: Scope): Promise<Response> {
    if (!s.cookies.length && !Object.keys(s.headers).length) return res
    const h = new Headers(res.headers)
    for (const [k, v] of Object.entries(s.headers)) if (!h.has(k)) h.set(k, v)
    for (const c of s.cookies) h.append('set-cookie', c)
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h })
  }

  function route<C>(fn: RouteHandler<C>): RouteHandler<C> {
    return async (req, ctx) => {
      const s: Scope = { req, cookies: [], headers: {} }
      return scope.run(s, async () => {
        try {
          return await finish(await fn(req, ctx), s)
        } catch (err) {
          if (err instanceof ProblemError) return finish(err.toResponse(), s)
          throw err
        }
      })
    }
  }

  async function require(need?: Need): Promise<Principal> {
    const { d, req, inRoute } = await check(need ? { need } : {})
    if (d.kind === 'allowed') return d.principal
    const p = d.kind === 'refused' ? d.problem : unauthenticated
    if (inRoute) throw new ProblemError(p, d.kind === 'refused' ? d.response.headers : undefined)
    if (p.status === 401) redirect(withNext(options.signIn, req))
    if (stepUpCodes.has(p.code)) redirect(withNext(stepUp, req))
    throw new ProblemError(p)
  }

  return {
    client,
    proxy: { GET: proxied, POST: proxied, PUT: proxied, PATCH: proxied, DELETE: proxied, HEAD: proxied, OPTIONS: proxied },
    async principal() {
      const { d } = await check({})
      if (d.kind === 'refused') throw new ProblemError(d.problem)
      return d.kind === 'allowed' ? d.principal : undefined
    },
    require,
    route,
    approvable(need, describe, fn, o = {}) {
      const wait = o.wait === undefined ? undefined : waitSeconds(o.wait, 'wait')
      return route(async (req, ctx) => {
        const s = scope.getStore()!
        const d = await decide(client, req, { need, action: await describe(req, ctx), clientIp: clientIp(req.headers), wait })
        if (d.kind === 'refused') return d.response
        await carry(d, s)
        return fn(req, { ...ctx, principal: (d as Extract<Decision, { kind: 'allowed' }>).principal })
      })
    },
    async subject() {
      const { req } = await current()
      const c = credentialOf(req)
      if (!c) throw new ProblemError(unauthenticated)
      return c
    },
    as: subject => client.as(subject),
    gate(g = {}) {
      const signIn = g.signIn ?? options.signIn
      const open = [signIn, stepUp]
      const gated = (path: string) => gatedPath(path, g.matcher, open, g.public)
      return async req => {
        const url = req.nextUrl
        const reqHeaders = new Headers(req.headers)
        // Set on every request, so a client's own values never pass through.
        reqHeaders.set(pathHeader, url.pathname + url.search)
        reqHeaders.set(methodHeader, attestMethod(req.method))
        if (!gated(url.pathname)) return NextResponse.next({ request: { headers: reqHeaders } })
        const toSignIn = () => NextResponse.redirect(new URL(withNext(signIn, req), url))
        if (!credentialOf(req)) return toSignIn()
        if (g.check === false) return NextResponse.next({ request: { headers: reqHeaders } })
        const d = await decide(client, req, { clientIp: clientIp(req.headers) })
        if (d.kind === 'refused') return new NextResponse(d.response.body, { status: d.response.status, headers: d.response.headers })
        if (d.kind === 'anonymous') {
          const res = toSignIn()
          for (const c of d.setCookies) res.headers.append('set-cookie', c)
          return res
        }
        // A rotated cookie goes to the browser and to this request's render.
        const rotated = d.setCookies.map(parseSetCookie).find(c => c.name === sessionCookie)
        if (rotated) {
          const jar = (reqHeaders.get('cookie') ?? '').split(';').map(s => s.trim()).filter(s => s && !s.startsWith(sessionCookie + '='))
          reqHeaders.set('cookie', [...jar, `${sessionCookie}=${rotated.value}`].join('; '))
        }
        const res = NextResponse.next({ request: { headers: reqHeaders } })
        for (const [k, v] of Object.entries(d.headers)) res.headers.set(k, v)
        for (const c of d.setCookies) res.headers.append('set-cookie', c)
        return res
      }
    },
  }
}

type CookieSpec = {
  name: string
  value: string
  path?: string
  expires?: Date
  maxAge?: number
  secure?: boolean
  httpOnly?: boolean
  sameSite?: 'lax' | 'strict' | 'none'
}

/** Parses a `Set-Cookie` value into the options `cookies().set` takes. */
export function parseSetCookie(header: string): CookieSpec {
  const [pair, ...attrs] = header.split(';')
  const i = pair.indexOf('=')
  const c: CookieSpec = { name: pair.slice(0, i).trim(), value: pair.slice(i + 1).trim() }
  for (const a of attrs) {
    const [k, ...rest] = a.split('=')
    const v = rest.join('=').trim()
    switch (k.trim().toLowerCase()) {
      case 'path': c.path = v; break
      case 'expires': c.expires = new Date(v); break
      case 'max-age': c.maxAge = Number(v); break
      case 'secure': c.secure = true; break
      case 'httponly': c.httpOnly = true; break
      case 'samesite': c.sameSite = v.toLowerCase() as CookieSpec['sameSite']; break
    }
  }
  return c
}
