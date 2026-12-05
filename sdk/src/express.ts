// The Express 5 adapter.

import type { NextFunction, Request as ExpressRequest, RequestHandler, Response as ExpressResponse } from 'express'
import { Readable } from 'node:stream'

import { applyTo, decide, type ApprovableOptions, type Decision, type Gate } from './adapt.ts'
import { clientIpReader, type TrustProxy } from './clientip.ts'
import { createTensile, waitSeconds, type Action, type Need, type Principal, type Subject, type Tensile, type TensileOptions } from './core.ts'
import { isProxied, type ProxyRoutes } from './proxy.ts'

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      /** The authenticated caller, set by `authenticate`, `need`, and `approvable`. `undefined` when signed out. */
      principal?: Principal
    }
  }
}

export type { ApprovableOptions } from './adapt.ts'

/** Options of the Express adapter. */
export interface ExpressOptions extends TensileOptions {
  /**
   * The forwarded header to read for the client's address. The adapter
   * reads it only when the socket's address is in `trustedProxies`, and
   * uses the socket's address otherwise. Express's own `trust proxy`
   * setting isn't consulted.
   */
  trustProxy?: TrustProxy
  /** The proxies' own addresses, as CIDRs. Defaults to none. */
  trustedProxies?: readonly string[]
  /** Reads the client's address another way. Overrides `trustProxy`. */
  clientIp?: (req: ExpressRequest) => string | undefined
}

/** A request whose principal is set. */
export type AuthedRequest = ExpressRequest & { principal: Principal }

/** The Express adapter. */
export interface ExpressAuth {
  /** The core client. */
  readonly client: Tensile
  /** Forwards the browser routes to the server. Mount it before body parsers: `app.use(auth.proxy())`. */
  proxy(routes?: ProxyRoutes): RequestHandler
  /** Sets `req.principal`, or leaves it `undefined` when signed out. Refuses a bad bearer token with 401. */
  authenticate(): RequestHandler
  /** Lets the request through only when the principal meets `need`. */
  need(need: Need): RequestHandler
  /**
   * Like `need`, and an agent that meets a human-only need may ask its
   * human to approve the action `describe` returns. `options.wait`
   * replaces `approvalWait` for this route.
   */
  approvable(need: Need, describe: (req: ExpressRequest) => Action, options?: ApprovableOptions): RequestHandler
  /** Calls on the person's behalf, with the request's own credential. */
  as(req: ExpressRequest): Subject
}

/** Creates the Express adapter. */
export function tensile(options: ExpressOptions): ExpressAuth {
  const client = createTensile(options)
  const read = clientIpReader(options)
  const clientIp = options.clientIp ?? ((req: ExpressRequest) => read(toHeaders(req), { address: req.socket.remoteAddress }))

  const gate = (g: (req: ExpressRequest) => Omit<Gate, 'clientIp'>): RequestHandler =>
    async (req: ExpressRequest, res: ExpressResponse, next: NextFunction) => {
      // The check ends when the client disconnects, so a waiting
      // approval check doesn't outlive the agent's request.
      const ac = new AbortController()
      const gone = () => { if (!res.writableFinished) ac.abort() }
      res.on('close', gone)
      try {
        const d = await decide(client, toFetchRequest(req, false, ac.signal), { ...g(req), clientIp: clientIp(req) })
        res.off('close', gone)
        if (ac.signal.aborted) return
        if (d.kind === 'refused') return void (await send(res, d.response))
        apply(res, d)
        req.principal = d.kind === 'allowed' ? d.principal : undefined
        next()
      } catch (err) {
        res.off('close', gone)
        next(err)
      }
    }

  return {
    client,
    proxy(routes = {}) {
      const handler = client.proxy(routes)
      return async (req, res, next) => {
        if (!isProxied(rawPath(req), routes)) return next()
        try {
          await send(res, await handler(toFetchRequest(req, true), { clientIp: clientIp(req) }))
        } catch (err) {
          next(err)
        }
      }
    },
    authenticate: () => gate(() => ({})),
    need: need => gate(() => ({ need })),
    approvable(need, describe, o = {}) {
      const wait = o.wait === undefined ? undefined : waitSeconds(o.wait, 'wait')
      return gate(req => ({ need, action: describe(req), wait }))
    },
    as: req => client.as(toFetchRequest(req, false)),
  }
}

// rawPath is the path as the client sent it, still encoded.
function rawPath(req: ExpressRequest): string {
  const u = req.originalUrl
  const q = u.indexOf('?')
  return q < 0 ? u : u.slice(0, q)
}

function toHeaders(req: ExpressRequest): Headers {
  const h = new Headers()
  for (const [k, v] of Object.entries(req.headers)) {
    if (Array.isArray(v)) for (const x of v) h.append(k, x)
    else if (v !== undefined) h.set(k, v)
  }
  return h
}

/**
 * Turns an Express request into a Fetch API request, with its body as a
 * stream when `body` is set, and `signal` as its signal.
 */
export function toFetchRequest(req: ExpressRequest, body: boolean, signal?: AbortSignal): Request {
  const url = `${req.protocol}://${req.get('host')}${req.originalUrl}`
  const withBody = body && req.method !== 'GET' && req.method !== 'HEAD'
  return new Request(url, {
    method: req.method,
    headers: toHeaders(req),
    ...(signal ? { signal } : {}),
    ...(withBody ? { body: Readable.toWeb(req) as ReadableStream, duplex: 'half' } : {}),
  } as RequestInit)
}

function apply(res: ExpressResponse, d: Decision): void {
  const h = new Headers()
  applyTo(h, d)
  h.forEach((v, k) => { if (k !== 'set-cookie') res.setHeader(k, v) })
  for (const c of h.getSetCookie()) res.append('set-cookie', c)
}

/** Writes a Fetch API response to Express, streaming its body. */
export async function send(res: ExpressResponse, out: Response): Promise<void> {
  res.status(out.status)
  out.headers.forEach((v, k) => { if (k !== 'set-cookie') res.setHeader(k, v) })
  for (const c of out.headers.getSetCookie()) res.append('set-cookie', c)
  if (!out.body) return void res.end()
  await new Promise<void>((resolve, reject) => {
    Readable.fromWeb(out.body as import('node:stream/web').ReadableStream).on('error', reject).pipe(res).on('finish', resolve).on('error', reject)
  })
}
