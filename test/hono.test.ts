import { Hono } from 'hono'
import { beforeEach, describe, expect, it } from 'vitest'
import {
  type AgentResolver,
  createAgentResolver,
  customFetch,
  errorResponse,
} from '../src/index.js'
import { type PoppyVariables, poppy, requirePoppySession, requireSignedIn } from '../src/hono.js'
import {
  COMPANY_ID,
  type DelegatedKey,
  type TestAgent,
  createTestAgent,
  delegate,
  fakeAccessToken,
  poppyRequest,
} from '../src/testing/index.js'

type Env = { Bindings: { AUTH_ISSUER: string }; Variables: PoppyVariables & { seen?: string } }

let agent: TestAgent
let key: DelegatedKey
let agents: AgentResolver
let verified: string[]

function app() {
  const a = new Hono<Env>()
  a.use(
    '/api/*',
    poppy<Env>((c) => ({
      audience: c.env.AUTH_ISSUER,
      agents,
      onVerified: (s) => {
        verified.push(s.clientId)
      },
    })),
  )
  a.get('/api/products', (c) => c.json({ poppy: c.var.poppy?.clientId ?? null }))
  a.post('/api/cart', requirePoppySession(), (c) => c.json({ mode: c.var.poppy!.mode }))
  a.get('/api/orders', requireSignedIn({ challenge: 'Bearer scope="orders:read"' }), (c) =>
    c.json({ ok: true }),
  )
  a.use(
    '/strict/*',
    poppy({
      audience: COMPANY_ID,
      agents,
      required: true,
      onError: (e) => errorResponse(e, { description: false }),
    }),
  )
  a.get('/strict/x', (c) => c.text('ok'))
  return a
}

const env = { AUTH_ISSUER: COMPANY_ID }

beforeEach(async () => {
  agent = await createTestAgent()
  key = await delegate(agent)
  agents = createAgentResolver({ [customFetch]: agent.fetch })
  verified = []
})

describe('poppy() on Hono', () => {
  it('lets an ordinary request through with c.var.poppy = null', async () => {
    const res = await app().request('https://shop.example/api/products', {}, env)
    expect(await res.json()).toEqual({ poppy: null })
  })

  it('verifies a Session and exposes it', async () => {
    const res = await app().fetch(
      await poppyRequest(key, { method: 'GET', url: 'https://shop.example/api/products' }),
      env,
    )
    expect(await res.json()).toEqual({ poppy: agent.clientId })
    expect(verified).toEqual([agent.clientId])
  })

  it('refuses a bad Session with 400 invalid_session', async () => {
    const res = await app().fetch(
      await poppyRequest(key, {
        method: 'GET',
        url: 'https://shop.example/api/products',
        aud: 'https://other.example',
      }),
      env,
    )
    expect(res.status).toBe(400)
    expect(await res.json()).toMatchObject({ error: 'invalid_session' })
  })

  it('requirePoppySession allows signed-out Sessions and refuses requests without one', async () => {
    const ok = await app().fetch(
      await poppyRequest(key, { method: 'POST', url: 'https://shop.example/api/cart', body: '{}' }),
      env,
    )
    expect(await ok.json()).toEqual({ mode: 'signed-out' })
    const none = await app().request('https://shop.example/api/cart', { method: 'POST' }, env)
    expect(none.status).toBe(400)
  })

  it('requireSignedIn challenges a signed-out Session and passes a signed-in one', async () => {
    const out = await app().fetch(
      await poppyRequest(key, { method: 'GET', url: 'https://shop.example/api/orders' }),
      env,
    )
    expect(out.status).toBe(401)
    expect(out.headers.get('www-authenticate')).toBe('Bearer scope="orders:read"')
    const token = fakeAccessToken({ client_id: agent.clientId })
    const signedIn = await app().fetch(
      await poppyRequest(key, {
        method: 'GET',
        url: 'https://shop.example/api/orders',
        accessToken: token,
      }),
      env,
    )
    expect(signedIn.status).toBe(200)
  })

  it('required: true refuses a request without the header, with a custom error response', async () => {
    const res = await app().request('https://shop.example/strict/x', {}, env)
    expect(res.status).toBe(400)
    expect(await res.json()).toEqual({ error: 'invalid_session' })
  })
})
