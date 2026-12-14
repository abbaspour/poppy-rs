// Type-level checks: compiled by `tsc -p test-d`, never run.
import { Hono, type MiddlewareHandler } from 'hono'
import {
  agentCache,
  createAgentResolver,
  type PoppySession,
  type VerifiedPoppySession,
} from '../src/index.js'
import { kvAgentCache, kvReplay } from '../src/adapters/cloudflare.js'
import { type PoppyVariables, poppy, requirePoppySession, requireSignedIn } from '../src/hono.js'

type Equals<A, B> = [A] extends [B] ? ([B] extends [A] ? true : never) : never
const assertType = <T extends true>(_: T) => {}

declare const kv: KVNamespace
const agents = createAgentResolver({ [agentCache]: kvAgentCache(kv) })
kvReplay(kv)

type AppEnv = {
  Bindings: { AUTH_ISSUER: string; CACHE: KVNamespace }
  Variables: PoppyVariables & { requestId: string }
}
const app = new Hono<AppEnv>()

// the middleware plugs into Hono, and the options function sees typed bindings
app.use(
  '/api/*',
  poppy<AppEnv>((c) => ({ audience: c.env.AUTH_ISSUER, agents })),
)
app.use('*', poppy({ audience: 'https://shop.example', agents }))
app.get(
  '/api/cart',
  requirePoppySession(),
  requireSignedIn<AppEnv>({ challenge: (c) => `Bearer realm="${c.env.AUTH_ISSUER}"` }),
  (c) => {
    const s = c.var.poppy
    assertType<Equals<typeof s, PoppySession | null>>(true)
    if (s?.verified) {
      const v: VerifiedPoppySession = s
      return c.json({ client: v.clientId, jkt: v.delegation.jkt })
    }
    return c.json({})
  },
)

// assignable to Hono's own middleware type
const mw: MiddlewareHandler<AppEnv> = poppy({ audience: 'https://shop.example', agents })
void mw

// @ts-expect-error audience must be a string or a list of strings
poppy({ audience: 1, agents })

// without a type parameter, c.env is any, as in an untyped Hono app
app.use(
  '/x/*',
  poppy((c) => ({ audience: c.env.WHATEVER, agents })),
)

// @ts-expect-error a typed env catches a binding that doesn't exist
poppy<AppEnv>((c) => ({ audience: c.env.MISSING, agents }))
