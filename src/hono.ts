/**
 * Hono middleware. It has no dependency on Hono, not even for types: the middleware accepts any
 * context with `req.raw`, `env`, `get` and `set`, so it works with whichever Hono version the
 * application uses.
 *
 * Mount it before the access token middleware. It verifies `Poppy-Session` when the request has
 * one, refuses the request with HTTP 400 when it doesn't verify, and sets `c.var.poppy` to the
 * verified Session, or `null`.
 *
 * Pass your Hono `Env` as the type parameter to type `c.env` in the options function:
 * `poppy<AppEnv>((c) => …)`. Without it, `c.env` is `any`.
 *
 * @example
 *
 * ```ts
 * import { Hono } from 'hono'
 * import { createAgentResolver } from '@abbaspour/poppy-rs'
 * import { type PoppyVariables, poppy, requirePoppySession, requireSignedIn } from '@abbaspour/poppy-rs/hono'
 *
 * type AppEnv = { Bindings: { AUTH_ISSUER: string; ORIGIN: string }; Variables: PoppyVariables }
 * const agents = createAgentResolver()
 * const app = new Hono<AppEnv>()
 *
 * app.use('/api/*', poppy<AppEnv>((c) => ({ audience: c.env.AUTH_ISSUER, agents, publicUrl: c.env.ORIGIN })))
 * app.use('/api/*', bearerAuth()) // your access token middleware
 *
 * app.get('/api/products', (c) => c.json(products))                               // anyone
 * app.post('/api/cart/items', requirePoppySession(), (c) => addItem(c.var.poppy!)) // a Session, signed out or in
 * app.get('/api/orders', requireSignedIn(), (c) => listOrders(c.var.poppy!))       // a signed-in Session
 * ```
 *
 * @module
 */
import { PoppyError, PoppySessionMissing, errorResponse } from './errors.js'
import {
  type PoppySession,
  type VerifiedPoppySession,
  type VerifyPoppyRequestOptions,
  validateVerifyOptions,
  verifyPoppyRequest,
} from './verify.js'

/** Add to your Hono `Variables` so `c.var.poppy` is typed. */
export interface PoppyVariables {
  poppy: PoppySession | null
}

/** The shape of a Hono `Env`: `Bindings` and `Variables`. */
export interface PoppyEnv {
  Bindings?: object
  Variables?: object
}

/** The parts of a Hono `Context` this middleware uses. */
export interface PoppyContext<E extends PoppyEnv = any> {
  req: { raw: Request }
  env: E extends { Bindings: infer B } ? B : any
  get(key: 'poppy'): PoppySession | null | undefined
  set(key: 'poppy', value: PoppySession | null): void
}

type Next = () => Promise<void>

/** A Hono-compatible middleware function. */
export type PoppyMiddleware<E extends PoppyEnv = any> = (
  c: PoppyContext<E>,
  next: Next,
) => Promise<Response | void>

/** Options for {@link poppy}. */
export interface PoppyMiddlewareOptions<
  E extends PoppyEnv = any,
> extends VerifyPoppyRequestOptions {
  /**
   * Refuse requests without `Poppy-Session` with `invalid_session`. Defaults to false: the request
   * continues with `c.var.poppy` set to `null`, as an ordinary website request.
   */
  required?: boolean
  /** Builds the response for a refused request. Defaults to {@link errors.errorResponse}. */
  onError?: (error: PoppyError, c: PoppyContext<E>) => Response | Promise<Response>
  /** Called after a Session verifies, before the next middleware, for logs and diagnostics. */
  onVerified?: (session: PoppySession, c: PoppyContext<E>) => void | Promise<void>
}

/**
 * Creates the middleware.
 *
 * @param options Options, or a function of the context that returns them, so that Workers bindings
 *   in `c.env` can be used. Keep the resolver (`agents`) outside the function so that its cache is
 *   shared between requests.
 */
export function poppy<E extends PoppyEnv = any>(
  options:
    | PoppyMiddlewareOptions<E>
    | ((c: PoppyContext<E>) => PoppyMiddlewareOptions<E> | Promise<PoppyMiddlewareOptions<E>>),
): PoppyMiddleware<E> {
  if (typeof options !== 'function') validateVerifyOptions(options)
  return async (c, next) => {
    const opts = typeof options === 'function' ? await options(c) : options
    const refuse = (error: PoppyError) =>
      opts.onError ? opts.onError(error, c) : errorResponse(error)
    const result = await verifyPoppyRequest(c.req.raw, opts)
    switch (result.state) {
      case 'absent':
        if (opts.required)
          return refuse(
            new PoppySessionMissing('missing Poppy-Session header', { reason: 'missing' }),
          )
        c.set('poppy', null)
        return next()
      case 'rejected':
        return refuse(result.error)
      default:
        c.set('poppy', result.session)
        await opts.onVerified?.(result.session, c)
        return next()
    }
  }
}

/** Options for the route guards. */
export interface GuardOptions<E extends PoppyEnv = any> {
  /** Builds the response for a refused request. */
  onError?: (error: PoppyError, c: PoppyContext<E>) => Response | Promise<Response>
}

function verifiedSession(c: PoppyContext): VerifiedPoppySession | undefined {
  const s = c.get('poppy')
  return s?.verified ? s : undefined
}

function missing<E extends PoppyEnv>(
  c: PoppyContext<E>,
  options: GuardOptions<E> | undefined,
): Response | Promise<Response> {
  const error = new PoppySessionMissing('this endpoint needs a verified Poppy-Session header', {
    reason: 'missing',
  })
  return options?.onError ? options.onError(error, c) : errorResponse(error)
}

/**
 * Lets a request through only when {@link poppy} verified its Session, signed in or signed out. For
 * endpoints whose handling depends on Session claims (§5.3).
 */
export function requirePoppySession<E extends PoppyEnv = any>(
  options?: GuardOptions<E>,
): PoppyMiddleware<E> {
  return async (c, next) => (verifiedSession(c) ? next() : missing(c, options))
}

/** Options for {@link requireSignedIn}. */
export interface SignedInGuardOptions<E extends PoppyEnv = any> extends GuardOptions<E> {
  /**
   * The `WWW-Authenticate` challenge for a signed-out Session, such as
   * `Bearer resource_metadata="https://shop.example/.well-known/oauth-protected-resource", scope="orders:read"`.
   * Defaults to `Bearer`.
   */
  challenge?: string | ((c: PoppyContext<E>) => string)
}

/**
 * Lets a request through only when it has a verified Session and an access token bound to it by
 * `ath`. A signed-out Session gets HTTP 401 with a `WWW-Authenticate` challenge (RFC 6750 §3.1),
 * which tells the agent to sign the User in. The access token itself is your token middleware's to
 * validate.
 */
export function requireSignedIn<E extends PoppyEnv = any>(
  options?: SignedInGuardOptions<E>,
): PoppyMiddleware<E> {
  return async (c, next) => {
    const s = verifiedSession(c)
    if (!s) return missing(c, options)
    if (s.mode === 'signed-in') return next()
    const challenge =
      typeof options?.challenge === 'function'
        ? options.challenge(c)
        : (options?.challenge ?? 'Bearer')
    return new Response(null, {
      status: 401,
      headers: { 'www-authenticate': challenge, 'cache-control': 'no-store' },
    })
  }
}
