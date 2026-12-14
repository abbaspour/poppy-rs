import { beforeEach, describe, expect, it } from 'vitest'
import { generateKeyPair } from 'jose'
import {
  type AgentResolver,
  type PoppyResult,
  type VerifyPoppyRequestOptions,
  createAgentResolver,
  customFetch,
  errorResponse,
  errors,
  verifyPoppyRequest,
} from '../src/index.js'
import {
  CLIENT_ID,
  COMPANY_ID,
  type DelegatedKey,
  type TestAgent,
  createTestAgent,
  delegate,
  fakeAccessToken,
  poppyRequest,
  sessionHeaders,
} from '../src/testing/index.js'

const URL_ = 'https://shop.example/api/cart'
const TOKEN = fakeAccessToken({ client_id: CLIENT_ID, sub: 'auth0|123' })

let agent: TestAgent
let key: DelegatedKey
let agents: AgentResolver
let opts: VerifyPoppyRequestOptions

beforeEach(async () => {
  agent = await createTestAgent()
  key = await delegate(agent)
  agents = createAgentResolver({ [customFetch]: agent.fetch })
  opts = { audience: COMPANY_ID, agents }
})

function rejected(result: PoppyResult): InstanceType<typeof errors.PoppyError> {
  if (result.state !== 'rejected') throw new Error(`expected a rejection, got ${result.state}`)
  return result.error
}

async function verify(
  req: Request | Promise<Request>,
  o: Partial<VerifyPoppyRequestOptions> = {},
): Promise<PoppyResult> {
  return verifyPoppyRequest(await req, { ...opts, ...o })
}

describe('verifyPoppyRequest: accepted', () => {
  it('verifies a signed-out request', async () => {
    const result = await verify(poppyRequest(key, { method: 'GET', url: URL_ }))
    expect(result.state).toBe('verified')
    if (result.state !== 'verified') return
    const s = result.session
    expect(s).toMatchObject({
      verified: true,
      mode: 'signed-out',
      clientId: CLIENT_ID,
      userId: 'usr_Q7c1vK',
      sessionId: 'Yx2b7Qd_Kp8mR3vT1nWc4A',
      version: { major: 1, minor: 0, raw: '1.0' },
    })
    expect(s.accessToken).toBeUndefined()
    expect(s.agent.metadata.client_name).toBe('Test Agent')
    expect(s.agent.provenance.source).toBe('fetched')
    expect(s.delegation.jkt).toBe(key.thumbprint)
  })

  it('verifies a signed-in request whose ath covers the access token', async () => {
    const result = await verify(
      poppyRequest(key, { method: 'POST', url: URL_, accessToken: TOKEN, body: '{}' }),
    )
    expect(result.state).toBe('verified')
    if (result.state === 'verified') {
      expect(result.session.mode).toBe('signed-in')
      expect(result.session.accessToken).toBe(TOKEN)
    }
  })

  it('accepts the DPoP scheme', async () => {
    const result = await verify(
      poppyRequest(key, { method: 'GET', url: URL_, accessToken: TOKEN, dpop: true }),
    )
    expect(result.state).toBe('verified')
  })

  it("doesn't expect the delegated key to stay the same (§5.2)", async () => {
    expect((await verify(poppyRequest(key, { method: 'GET', url: URL_ }))).state).toBe('verified')
    const other = await delegate(agent)
    expect((await verify(poppyRequest(other, { method: 'GET', url: URL_ }))).state).toBe('verified')
  })

  it('accepts a delegation signed with PS384 (§5.2, §10.7)', async () => {
    const rsa = await createTestAgent({ alg: 'PS384' })
    const k = await delegate(rsa)
    const result = await verify(poppyRequest(k, { method: 'GET', url: URL_ }), {
      agents: createAgentResolver({ [customFetch]: rsa.fetch }),
    })
    expect(result.state).toBe('verified')
  })

  it('ignores the query when comparing htu (RFC 9449 §4.3)', async () => {
    const result = await verify(poppyRequest(key, { method: 'GET', url: `${URL_}?page=2` }))
    expect(result.state).toBe('verified')
  })

  it('builds htu from a configured public origin and path prefix', async () => {
    const jwt = await sessionHeaders(key, {
      method: 'GET',
      url: 'https://api.shop.example/v1/cart',
    })
    const internal = new Request('http://10.0.0.7:8787/cart', { headers: jwt })
    expect((await verify(internal, { publicUrl: 'https://api.shop.example/v1' })).state).toBe(
      'verified',
    )
    expect(
      (await verify(internal, { publicUrl: () => 'https://api.shop.example/v1/cart' })).state,
    ).toBe('verified')
    expect(rejected(await verify(internal)).claim).toBe('htu')
  })

  it('parses Poppy-Extensions', async () => {
    const result = await verify(
      poppyRequest(key, {
        method: 'GET',
        url: URL_,
        extensions: '"operations";v="3", "links";v=1',
      }),
    )
    if (result.state !== 'verified') throw new Error(result.state)
    expect(result.session.extensions.get('operations')?.v).toBe(3)
    expect(result.session.extensions.get('links')?.v).toBe(1)
  })

  it('declares no extensions when Poppy-Extensions fails to parse (§3.4)', async () => {
    const result = await verify(
      poppyRequest(key, { method: 'GET', url: URL_, extensions: '"operations";v=3,' }),
    )
    if (result.state !== 'verified') throw new Error(result.state)
    expect(result.session.extensions.size).toBe(0)
  })

  it('is absent without a Poppy-Session header', async () => {
    expect((await verify(new Request(URL_))).state).toBe('absent')
  })
})

describe('verifyPoppyRequest: refused (kit catalogue)', () => {
  const cases: Array<[string, () => Promise<Request>, string, string?]> = [
    [
      'typ',
      () => poppyRequest(key, { method: 'GET', url: URL_, typ: 'JWT' }),
      'ERR_POPPY_SESSION_INVALID',
      'typ',
    ],
    [
      'no delegation',
      () => poppyRequest(key, { method: 'GET', url: URL_, noDelegation: true }),
      'ERR_POPPY_DELEGATION_INVALID',
      'poppy_dlg',
    ],
    [
      'signed with the jwks_uri key, without a delegation',
      () =>
        poppyRequest(key, {
          method: 'GET',
          url: URL_,
          noDelegation: true,
          signWith: agent.rootPrivate,
          kid: agent.rootJwk.kid!,
        }),
      'ERR_POPPY_DELEGATION_INVALID',
      'poppy_dlg',
    ],
    [
      "kid isn't the delegated key's thumbprint",
      () => poppyRequest(key, { method: 'GET', url: URL_, kid: 'abc' }),
      'ERR_POPPY_SESSION_INVALID',
      'kid',
    ],
    [
      'signed with another key',
      async () =>
        poppyRequest(key, {
          method: 'GET',
          url: URL_,
          signWith: (await generateKeyPair('ES256')).privateKey,
        }),
      'ERR_POPPY_SESSION_INVALID',
    ],
    [
      'aud',
      () => poppyRequest(key, { method: 'GET', url: URL_, aud: 'https://other.example' }),
      'ERR_POPPY_CLAIM_VALIDATION_FAILED',
      'aud',
    ],
    [
      'htm',
      async () => {
        const headers = await sessionHeaders(key, { method: 'GET', url: URL_ })
        return new Request(URL_, { method: 'DELETE', headers })
      },
      'ERR_POPPY_CLAIM_VALIDATION_FAILED',
      'htm',
    ],
    [
      'htu',
      async () =>
        new Request('https://shop.example/api/orders', {
          headers: await sessionHeaders(key, { method: 'GET', url: URL_ }),
        }),
      'ERR_POPPY_CLAIM_VALIDATION_FAILED',
      'htu',
    ],
    [
      'iat an hour old',
      () =>
        poppyRequest(key, { method: 'GET', url: URL_, iat: Math.floor(Date.now() / 1000) - 3600 }),
      'ERR_POPPY_CLAIM_VALIDATION_FAILED',
      'iat',
    ],
    [
      'iat in the future',
      () =>
        poppyRequest(key, { method: 'GET', url: URL_, iat: Math.floor(Date.now() / 1000) + 600 }),
      'ERR_POPPY_CLAIM_VALIDATION_FAILED',
      'iat',
    ],
    [
      'bad sid',
      () => poppyRequest(key, { method: 'GET', url: URL_, sid: 'has space' }),
      'ERR_POPPY_CLAIM_VALIDATION_FAILED',
      'sid',
    ],
    [
      'ath without a token',
      () => poppyRequest(key, { method: 'GET', url: URL_, ath: 'abc' }),
      'ERR_POPPY_ACCESS_TOKEN_BINDING_FAILED',
      'ath',
    ],
    [
      'ath for another token',
      () =>
        poppyRequest(key, {
          method: 'GET',
          url: URL_,
          accessToken: TOKEN,
          ath: 'fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo',
        }),
      'ERR_POPPY_ACCESS_TOKEN_BINDING_FAILED',
      'ath',
    ],
    [
      'a token without ath',
      async () => {
        const headers = await sessionHeaders(key, { method: 'GET', url: URL_ })
        return new Request(URL_, { headers: { ...headers, authorization: `Bearer ${TOKEN}` } })
      },
      'ERR_POPPY_ACCESS_TOKEN_BINDING_FAILED',
      'ath',
    ],
    [
      'a token issued to another client',
      () =>
        poppyRequest(key, {
          method: 'GET',
          url: URL_,
          accessToken: fakeAccessToken({ azp: 'https://other.example/agent.json' }),
        }),
      'ERR_POPPY_ACCESS_TOKEN_BINDING_FAILED',
      'client_id',
    ],
    [
      "an opaque token, when the client can't be told",
      () => poppyRequest(key, { method: 'GET', url: URL_, accessToken: 'opaque-token' }),
      'ERR_POPPY_ACCESS_TOKEN_BINDING_FAILED',
      'client_id',
    ],
    [
      'no Poppy-Version',
      () => poppyRequest(key, { method: 'GET', url: URL_, version: null }),
      'ERR_POPPY_VERSION_UNSUPPORTED',
    ],
    [
      'Poppy-Version 2.0',
      () => poppyRequest(key, { method: 'GET', url: URL_, version: '2.0' }),
      'ERR_POPPY_VERSION_UNSUPPORTED',
    ],
    [
      'a malformed header',
      async () =>
        new Request(URL_, { headers: { 'poppy-session': 'not-a-jwt', 'poppy-version': '1.0' } }),
      'ERR_POPPY_SESSION_INVALID',
    ],
  ]

  for (const [name, make, code, claim] of cases) {
    it(name, async () => {
      const err = rejected(await verify(make()))
      expect(err.code).toBe(code)
      if (claim) expect(err.claim).toBe(claim)
      expect(err.status).toBe(400)
      expect(err.error).toBe(
        code === 'ERR_POPPY_VERSION_UNSUPPORTED' ? 'version_unsupported' : 'invalid_session',
      )
    })
  }

  it('accepts a later 1.x minor version and refuses an incompatible 0.x one', async () => {
    expect(
      (await verify(poppyRequest(key, { method: 'GET', url: URL_, version: '1.1' }))).state,
    ).toBe('verified')
    const err = rejected(
      await verify(poppyRequest(key, { method: 'GET', url: URL_, version: '0.5' }), {
        versions: ['0.4'],
      }),
    )
    expect(err).toBeInstanceOf(errors.PoppyVersionUnsupported)
  })
})

describe('delegations (§5.2)', () => {
  const now = () => Math.floor(Date.now() / 1000)
  const cases: Array<[string, () => Promise<DelegatedKey>, string?]> = [
    ['expired', () => delegate(agent, { iat: now() - 7200, exp: now() - 3600 }), 'exp'],
    [
      'lasting more than 24 hours',
      () => delegate(agent, { iat: now(), exp: now() + 25 * 3600 }),
      'exp',
    ],
    ['with the wrong typ', () => delegate(agent, { typ: 'JWT' }), 'typ'],
    ['for another iss', () => delegate(agent, { iss: 'https://other.example/agent.json' }), 'iss'],
    ['with a private key in cnf.jwk', () => delegate(agent, { cnfExtra: { d: 'AAAA' } }), 'cnf'],
    [
      'signed by a key not in jwks_uri',
      async () => delegate(agent, { signWith: (await generateKeyPair('ES256')).privateKey }),
    ],
  ]
  for (const [name, make, claim] of cases) {
    it(`refuses one ${name}`, async () => {
      const k = await make()
      const err = rejected(await verify(poppyRequest(k, { method: 'GET', url: URL_ })))
      expect(err).toBeInstanceOf(errors.PoppyDelegationInvalid)
      if (claim) expect(err.claim).toBe(claim)
    })
  }

  it('refuses one naming an unknown kid', async () => {
    const k = await delegate(agent, { kid: 'unknown' })
    const err = rejected(await verify(poppyRequest(k, { method: 'GET', url: URL_ })))
    expect(err).toBeInstanceOf(errors.AgentMetadataError)
  })

  it('stops trusting a delegation once its key leaves jwks_uri and the copy is refetched (§10.7)', async () => {
    expect((await verify(poppyRequest(key, { method: 'GET', url: URL_ }))).state).toBe('verified')
    agent.docs.set(agent.jwksUri, { body: { keys: [] } })
    await agents.reload(agent.clientId)
    const err = rejected(await verify(poppyRequest(key, { method: 'GET', url: URL_ })))
    expect(err).toBeInstanceOf(errors.AgentMetadataError)
  })
})

describe('agent metadata (§4.1)', () => {
  it("refuses metadata whose client_id isn't its URL", async () => {
    agent.docs.set(agent.clientId, {
      body: { client_id: 'https://agent.example/other.json', jwks_uri: agent.jwksUri },
    })
    const err = rejected(await verify(poppyRequest(key, { method: 'GET', url: URL_ })))
    expect(err).toBeInstanceOf(errors.AgentMetadataError)
    expect(err.reason).toBe('mismatch')
  })

  it('refuses a jwks_uri on another domain', async () => {
    agent.docs.set(agent.clientId, {
      body: { client_id: agent.clientId, jwks_uri: 'https://elsewhere.example/jwks.json' },
    })
    expect(rejected(await verify(poppyRequest(key, { method: 'GET', url: URL_ })))).toBeInstanceOf(
      errors.AgentMetadataError,
    )
  })

  it("doesn't follow redirects", async () => {
    agent.docs.set(agent.clientId, {
      body: '',
      status: 302,
      headers: { location: 'https://agent.example/x' },
    })
    const err = rejected(await verify(poppyRequest(key, { method: 'GET', url: URL_ })))
    expect(err.message).toMatch(/redirect/)
  })

  it('marks a server failure as transient', async () => {
    agent.docs.set(agent.clientId, { body: '', status: 503 })
    const err = rejected(await verify(poppyRequest(key, { method: 'GET', url: URL_ })))
    expect(err).toBeInstanceOf(errors.AgentMetadataError)
    expect((err as InstanceType<typeof errors.AgentMetadataError>).transient).toBe(true)
  })
})

describe('policy, replay and sessions', () => {
  it('refuses a blocked agent before fetching anything', async () => {
    const err = rejected(
      await verify(poppyRequest(key, { method: 'GET', url: URL_ }), {
        policy: { block: [CLIENT_ID] },
      }),
    )
    expect(err).toBeInstanceOf(errors.PoppyAgentRefused)
    expect(err.error).toBe('invalid_session')
    expect(agent.calls).toEqual([])
  })

  it('passes the verified agent to an allow callback', async () => {
    const seen: string[] = []
    const allow = (a: { clientId: string; metadata: { client_name?: string } }) => {
      seen.push(`${a.clientId} ${a.metadata.client_name}`)
      return false
    }
    const err = rejected(
      await verify(poppyRequest(key, { method: 'GET', url: URL_ }), { policy: { allow } }),
    )
    expect(err).toBeInstanceOf(errors.PoppyAgentRefused)
    expect(seen).toEqual([`${CLIENT_ID} Test Agent`])
    expect(
      (
        await verify(poppyRequest(key, { method: 'GET', url: URL_ }), {
          policy: { allow: new Set([CLIENT_ID]) },
        })
      ).state,
    ).toBe('verified')
  })

  it('refuses a replayed jti when a replay check is set', async () => {
    const seen = new Set<string>()
    const replay = async (k: string) => {
      if (seen.has(k)) return true
      seen.add(k)
      return false
    }
    const req = await poppyRequest(key, { method: 'GET', url: URL_, jti: 'same' })
    expect((await verify(req.clone(), { replay })).state).toBe('verified')
    expect(rejected(await verify(req, { replay }))).toBeInstanceOf(errors.PoppyReplayed)
  })

  it('answers session_ended for an ended Session, and refuses a changed agent_id', async () => {
    const ended = rejected(
      await verify(poppyRequest(key, { method: 'GET', url: URL_ }), {
        sessions: async () => ({ ended: true }),
      }),
    )
    expect(ended.error).toBe('session_ended')
    const changed = rejected(
      await verify(poppyRequest(key, { method: 'GET', url: URL_, agentId: 'a2' }), {
        sessions: async () => ({ agentId: 'a1' }),
      }),
    )
    expect(changed.claim).toBe('agent_id')
  })

  it('lets clientIdOf skip the comparison for a token', async () => {
    const result = await verify(
      poppyRequest(key, { method: 'GET', url: URL_, accessToken: 'opaque-token' }),
      {
        accessToken: { clientIdOf: () => null },
      },
    )
    expect(result.state).toBe('verified')
  })
})

describe('decode mode', () => {
  it('decodes without fetching or verifying', async () => {
    const result = await verifyPoppyRequest(
      await poppyRequest(key, { method: 'GET', url: URL_, aud: 'https://whatever.example' }),
      {
        mode: 'decode',
      },
    )
    expect(result.state).toBe('decoded')
    if (result.state === 'decoded') {
      expect(result.session.verified).toBe(false)
      expect(result.session.clientId).toBe(CLIENT_ID)
    }
    expect(agent.calls).toEqual([])
  })

  it('still refuses a malformed header', async () => {
    const req = new Request(URL_, { headers: { 'poppy-session': 'a.b.c' } })
    expect((await verifyPoppyRequest(req, { mode: 'decode' })).state).toBe('rejected')
  })
})

describe('options and errors', () => {
  it('throws TypeError for a misconfiguration', async () => {
    const req = await poppyRequest(key, { method: 'GET', url: URL_ })
    await expect(verifyPoppyRequest(req, { agents })).rejects.toThrow(TypeError)
    await expect(verifyPoppyRequest(req, { audience: COMPANY_ID })).rejects.toThrow(TypeError)
    await expect(verifyPoppyRequest(req, { ...opts, versions: ['1'] })).rejects.toThrow(TypeError)
    expect(() => createAgentResolver({ timeoutDuration: -1 })).toThrow(TypeError)
  })

  it('builds the §7 error response', async () => {
    const err = rejected(
      await verify(poppyRequest(key, { method: 'GET', url: URL_, aud: 'https://other.example' })),
    )
    const res = errorResponse(err)
    expect(res.status).toBe(400)
    expect(res.headers.get('cache-control')).toBe('no-store')
    expect(res.headers.get('www-authenticate')).toBeNull()
    expect(await res.json()).toEqual({ error: 'invalid_session', error_description: err.message })
  })
})

describe('delegation cache', () => {
  it('misses when the kid is reused for different key material', async () => {
    expect((await verify(poppyRequest(key, { method: 'GET', url: URL_ }))).state).toBe('verified')
    const other = await createTestAgent()
    agent.docs.set(agent.jwksUri, {
      body: { keys: [{ ...other.rootJwk, kid: agent.rootJwk.kid }] },
    })
    await agents.reload(agent.clientId)
    expect(rejected(await verify(poppyRequest(key, { method: 'GET', url: URL_ })))).toBeInstanceOf(
      errors.PoppyDelegationInvalid,
    )
  })
})
