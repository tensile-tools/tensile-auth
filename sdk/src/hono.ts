// The Hono adapter, for Hono 4 and 5.

import type { Context, Handler, MiddlewareHandler } from 'hono'

import { decide, type ApprovableOptions, type Gate } from './adapt.ts'
import { clientIpReader, type Peer, type TrustProxy } from './clientip.ts'
import { createTensile, waitSeconds, type Action, type Need, type Principal, type Subject, type Tensile, type TensileOptions } from './core.ts'
import type { ProxyRoutes } from './proxy.ts'

export type { ApprovableOptions } from './adapt.ts'

/** The variables the adapter sets: `c.get('principal')`. */
export type TensileEnv = { Variables: { principal?: Principal } }

/** Options of the Hono adapter. */
export interface HonoOptions extends TensileOptions {
  /**
   * The forwarded header to read for the client's address. Under
   * `@hono/node-server` or Bun, the adapter reads it only when the
   * socket's address is in `trustedProxies`, and uses the socket's address
   * otherwise. On runtimes that expose no socket address, it reads the
   * header on every request, so the platform must overwrite it.
   */
  trustProxy?: TrustProxy
  /** The proxies' own addresses, as CIDRs. Defaults to none. */
  trustedProxies?: readonly string[]
  /** Reads the client's address another way. Overrides `trustProxy`. */
  clientIp?: (c: Context) => string | undefined
}

/** The Hono adapter. */
export interface HonoAuth {
  /** The core client. */
  readonly client: Tensile
  /** Forwards the browser routes to the server: `app.all('/auth/*', auth.proxy())`. */
  proxy(routes?: ProxyRoutes): Handler
  /** Sets `c.get('principal')`, or leaves it `undefined` when signed out. Refuses a bad bearer token with 401. */
  authenticate(): MiddlewareHandler<TensileEnv>
  /** Lets the request through only when the principal meets `need`. */
  need(need: Need): MiddlewareHandler<TensileEnv>
  /**
   * Like `need`, and an agent that meets a human-only need may ask its
   * human to approve the action `describe` returns. `options.wait`
   * replaces `approvalWait` for this route. The check ends when the
   * request's signal aborts.
   */
  approvable(need: Need, describe: (c: Context) => Action | Promise<Action>, options?: ApprovableOptions): MiddlewareHandler<TensileEnv>
  /** Calls on the person's behalf, with the request's own credential. */
  as(c: Context): Subject
}

// What each runtime passes as Hono's env: Node's @hono/node-server the
// request (incoming), Bun.serve the server (requestIP), and Deno.serve and
// deno serve the ServeHandlerInfo (remoteAddr).
type SocketEnv = {
  incoming?: { socket?: { remoteAddress?: string } }
  requestIP?: (r: Request) => { address: string } | null
  remoteAddr?: { hostname?: string }
}

function peerOf(c: Context): Peer {
  const env = c.env as SocketEnv | undefined
  if (env?.incoming?.socket) return { address: env.incoming.socket.remoteAddress }
  if (typeof env?.requestIP === 'function') return { address: env.requestIP(c.req.raw)?.address }
  if (env?.remoteAddr) return { address: env.remoteAddr.hostname }
  return undefined
}

/** Creates the Hono adapter. */
export function tensile(options: HonoOptions): HonoAuth {
  const client = createTensile(options)
  const read = clientIpReader(options)
  const clientIp = options.clientIp ?? ((c: Context) => read(c.req.raw.headers, peerOf(c)))

  const gate = (g: (c: Context) => Omit<Gate, 'clientIp'> | Promise<Omit<Gate, 'clientIp'>>): MiddlewareHandler<TensileEnv> =>
    async (c, next) => {
      const d = await decide(client, c.req.raw, { ...(await g(c)), clientIp: clientIp(c) })
      if (d.kind === 'refused') return d.response
      for (const [k, v] of Object.entries(d.headers)) c.header(k, v)
      for (const ck of d.setCookies) c.header('set-cookie', ck, { append: true })
      c.set('principal', d.kind === 'allowed' ? d.principal : undefined)
      await next()
    }

  return {
    client,
    proxy(routes = {}) {
      const handler = client.proxy(routes)
      return c => handler(c.req.raw, { clientIp: clientIp(c) })
    },
    authenticate: () => gate(() => ({})),
    need: need => gate(() => ({ need })),
    approvable(need, describe, o = {}) {
      const wait = o.wait === undefined ? undefined : waitSeconds(o.wait, 'wait')
      return gate(async c => ({ need, action: await describe(c), wait }))
    },
    as: c => client.as(c.req.raw),
  }
}
