import { beforeEach, describe, expect, it } from 'vitest'
import {
  type AgentResolver,
  createAgentResolver,
  customFetch,
  errors,
  verifyPoppyRequest,
} from '../src/index.js'
import {
  COMPANY_ID,
  type DelegatedKey,
  type TestAgent,
  type TestOperator,
  combineFetch,
  createTestAgent,
  createTestOperator,
  delegate,
  fakeAccessToken,
  poppyRequest,
  signWebBotAuth,
} from '../src/testing/index.js'
import {
  parseSignatureHeaders,
  signatureBase,
  verifyWebBotAuth,
  verifyWithJwk,
} from '../src/wba/index.js'

const URL_ = 'https://shop.example/api/cart'

let agent: TestAgent
let operator: TestOperator
let key: DelegatedKey
let agents: AgentResolver

beforeEach(async () => {
  agent = await createTestAgent()
  operator = await createTestOperator()
  key = await delegate(agent)
  agents = createAgentResolver({ [customFetch]: combineFetch(agent, operator) })
})

const signed = async (o: Parameters<typeof signWebBotAuth>[2] = {}, token?: string) =>
  signWebBotAuth(
    operator,
    await poppyRequest(key, { method: 'GET', url: URL_, ...(token ? { accessToken: token } : {}) }),
    o,
  )

describe('Web Bot Auth inside verifyPoppyRequest', () => {
  it('records a verified operator signature (String Signature-Agent)', async () => {
    const result = await verifyPoppyRequest(await signed(), {
      audience: COMPANY_ID,
      agents,
      webBotAuth: {},
    })
    if (result.state !== 'verified') throw new Error(result.state)
    expect(result.session.operator).toMatchObject({
      verified: true,
      keyid: operator.keyid,
      signatureAgent: operator.origin,
      directory: operator.directoryUrl,
      tag: 'web-bot-auth',
    })
  })

  it('accepts the Dictionary form of Signature-Agent', async () => {
    const token = fakeAccessToken({ client_id: agent.clientId })
    const result = await verifyPoppyRequest(await signed({ dictionary: true }, token), {
      audience: COMPANY_ID,
      agents,
      webBotAuth: { required: true },
    })
    expect(result.state).toBe('verified')
  })

  it('only records a missing signature, unless required (§5.3)', async () => {
    const req = await poppyRequest(key, { method: 'GET', url: URL_ })
    const result = await verifyPoppyRequest(req.clone(), {
      audience: COMPANY_ID,
      agents,
      webBotAuth: {},
    })
    if (result.state !== 'verified') throw new Error(result.state)
    expect(result.session.operator).toMatchObject({ verified: false, reason: 'missing' })
    const strict = await verifyPoppyRequest(req, {
      audience: COMPANY_ID,
      agents,
      webBotAuth: { required: true },
    })
    expect(strict.state === 'rejected' && strict.error).toBeInstanceOf(
      errors.PoppyOperatorSignatureInvalid,
    )
  })

  it('requires the signature to cover poppy-session and authorization', async () => {
    const token = fakeAccessToken({ client_id: agent.clientId })
    const req = await signed(
      { components: ['@authority', 'signature-agent', 'poppy-session'] },
      token,
    )
    const result = await verifyPoppyRequest(req, { audience: COMPANY_ID, agents, webBotAuth: {} })
    if (result.state !== 'verified') throw new Error(result.state)
    expect(result.session.operator).toMatchObject({ verified: false, reason: 'components' })
  })

  it('passes the operator result to the allow policy', async () => {
    let saw: unknown
    await verifyPoppyRequest(await signed(), {
      audience: COMPANY_ID,
      agents,
      webBotAuth: {},
      policy: {
        allow: (a) => {
          saw = a.operator?.verified
          return true
        },
      },
    })
    expect(saw).toBe(true)
  })
})

describe('verifyWebBotAuth', () => {
  const check = (req: Request, o: Partial<Parameters<typeof verifyWebBotAuth>[1]> = {}) =>
    verifyWebBotAuth(req, { agents, ...o })

  it('fails a tampered covered header', async () => {
    const req = await signed()
    const headers = new Headers(req.headers)
    headers.set('poppy-session', `${headers.get('poppy-session')}x`)
    expect(await check(new Request(req, { headers }))).toMatchObject({
      verified: false,
      reason: 'signature',
    })
  })

  it('fails an expired or future signature', async () => {
    const now = Math.floor(Date.now() / 1000)
    expect(await check(await signed({ created: now - 3600, expires: now - 3000 }))).toMatchObject({
      reason: 'expired',
    })
    expect(await check(await signed({ created: now + 600 }))).toMatchObject({
      reason: 'not_yet_valid',
    })
  })

  it('needs expires unless told otherwise', async () => {
    expect(await check(await signed({ expires: null }))).toMatchObject({ reason: 'malformed' })
    expect(await check(await signed({ expires: null }), { requireExpires: false })).toMatchObject({
      verified: true,
    })
  })

  it('ignores signatures with another tag', async () => {
    expect(await check(await signed({ tag: 'something-else' }))).toMatchObject({
      reason: 'no_matching_tag',
    })
  })

  it('refuses a directory the policy does not allow', async () => {
    expect(await check(await signed(), { directories: ['https://trusted.example'] })).toMatchObject(
      { reason: 'directory' },
    )
    expect(await check(await signed(), { directories: [operator.origin] })).toMatchObject({
      verified: true,
    })
  })

  it('reports an unknown keyid', async () => {
    expect(await check(await signed({ keyid: 'nope' }))).toMatchObject({ reason: 'key_not_found' })
  })

  it('uses configured keys when there is no Signature-Agent', async () => {
    const req = await signed({ noSignatureAgent: true })
    expect(await check(req)).toMatchObject({ reason: 'key_not_found' })
    expect(
      await check(req, { keys: (id) => (id === operator.keyid ? operator.jwk : undefined) }),
    ).toMatchObject({ verified: true })
  })

  it('checks nonces when asked', async () => {
    const seen = new Set<string>()
    const nonce = async (n: string) => (seen.has(n) ? true : (seen.add(n), false))
    const req = await signed({ nonce: 'n1' })
    expect(await check(req.clone(), { nonce })).toMatchObject({ verified: true })
    expect(await check(req, { nonce })).toMatchObject({ reason: 'replayed' })
  })
})

describe('RFC 9421 test vector (Appendix B.2.6, ed25519)', () => {
  // RFC 9421 B.1.4 test-key-ed25519, and the B.2 test request
  const jwk = {
    kty: 'OKP',
    crv: 'Ed25519',
    kid: 'test-key-ed25519',
    x: 'JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs',
  }
  const headers = new Headers({
    host: 'example.com',
    date: 'Tue, 20 Apr 2021 02:07:55 GMT',
    'content-type': 'application/json',
    'content-length': '18',
  })
  const input =
    'sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"'
  const signature =
    'sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:'
  const message = {
    method: 'POST',
    url: new URL('https://example.com/foo?param=Value&Pet=dog'),
    headers,
  }

  it('builds the signature base', () => {
    const [sig] = parseSignatureHeaders(input, signature)
    expect(signatureBase(sig!, message)).toBe(
      [
        '"date": Tue, 20 Apr 2021 02:07:55 GMT',
        '"@method": POST',
        '"@path": /foo',
        '"@authority": example.com',
        '"content-type": application/json',
        '"content-length": 18',
        '"@signature-params": ("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"',
      ].join('\n'),
    )
  })

  it('verifies the signature', async () => {
    const [sig] = parseSignatureHeaders(input, signature)
    expect(await verifyWithJwk(signatureBase(sig!, message), sig!.signature!, jwk, 'ed25519')).toBe(
      true,
    )
  })
})
