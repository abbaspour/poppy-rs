/**
 * A fake Personal Agent, and a fake Web Bot Auth operator, for testing a resource that uses this
 * library. Each option breaks one rule, so a test can check that the resource refuses it.
 *
 * @example
 *
 * ```ts
 * import { agentCache, createAgentResolver, customFetch, verifyPoppyRequest } from '@abbaspour/poppy-rs'
 * import { COMPANY_ID, createTestAgent, delegate, poppyRequest } from '@abbaspour/poppy-rs/testing'
 *
 * const agent = await createTestAgent()
 * const agents = createAgentResolver({ [customFetch]: agent.fetch })
 * const key = await delegate(agent)
 * const request = await poppyRequest(key, { method: 'GET', url: 'https://shop.example/api/cart' })
 * const result = await verifyPoppyRequest(request, { audience: COMPANY_ID, agents })
 * ```
 *
 * @module
 */
import { type JWK, SignJWT, calculateJwkThumbprint, exportJWK, generateKeyPair } from 'jose'
import type { FetchImplementation } from '../agent/resolver.js'
import {
  type InnerList,
  type Item,
  type Parameters,
  encodeBase64,
  serializeInnerList,
} from '../lib/sf.js'
import { sha256b64url } from '../lib/util.js'
import { signatureBase } from '../wba/httpsig.js'
import { DIRECTORY_PATH } from '../wba/web-bot-auth.js'

export const CLIENT_ID = 'https://agent.example/agent.json'
export const COMPANY_ID = 'https://shop.example'

/** A document a fake server answers with. */
export interface TestDocument {
  body: unknown
  status?: number
  headers?: Record<string, string>
}

/** A fake server's documents by URL, and the URLs it was asked for. */
export interface TestServer {
  docs: Map<string, TestDocument>
  /** Every URL fetched, in order. */
  calls: string[]
  fetch: FetchImplementation
}

function server(docs: Map<string, TestDocument>): TestServer {
  const calls: string[] = []
  const fetch: FetchImplementation = async (url) => {
    calls.push(url)
    const doc = docs.get(url)
    if (!doc) return new Response('not found', { status: 404 })
    const body = typeof doc.body === 'string' ? doc.body : JSON.stringify(doc.body)
    return new Response(body, {
      status: doc.status ?? 200,
      headers: { 'content-type': 'application/json', ...doc.headers },
    })
  }
  return { docs, calls, fetch }
}

/** Answers from the first server that has the URL. */
export function combineFetch(
  ...servers: Array<{ docs: Map<string, TestDocument>; fetch: FetchImplementation }>
): FetchImplementation {
  return async (url, init) => {
    for (const s of servers) if (s.docs.has(url)) return s.fetch(url, init)
    return new Response('not found', { status: 404 })
  }
}

/** A Personal Agent: its client metadata, its `jwks_uri` key, and a fetch that serves them. */
export interface TestAgent extends TestServer {
  clientId: string
  jwksUri: string
  /** The key in `jwks_uri` that signs delegations. */
  rootPrivate: CryptoKey
  rootJwk: JWK
  rootAlg: 'ES256' | 'PS384'
}

/**
 * Creates a Personal Agent.
 *
 * @param options.alg `PS384` gives a root key like a blind-signing agent's (§10.7).
 */
export async function createTestAgent(options?: {
  clientId?: string
  name?: string
  alg?: 'ES256' | 'PS384'
}): Promise<TestAgent> {
  const clientId = options?.clientId ?? CLIENT_ID
  const jwksUri = new URL('/jwks.json', clientId).href
  const alg = options?.alg ?? 'ES256'
  const { privateKey, publicKey } = await generateKeyPair(alg, { extractable: true })
  const pub = await exportJWK(publicKey)
  const rootJwk: JWK = { ...pub, kid: await calculateJwkThumbprint(pub), alg, use: 'sig' }
  const docs = new Map<string, TestDocument>([
    [
      clientId,
      {
        body: {
          client_id: clientId,
          client_name: options?.name ?? 'Test Agent',
          jwks_uri: jwksUri,
          redirect_uris: [],
        },
      },
    ],
    [jwksUri, { body: { keys: [rootJwk] } }],
  ])
  return { ...server(docs), clientId, jwksUri, rootPrivate: privateKey, rootJwk, rootAlg: alg }
}

/** A delegated key and the delegation that vouches for it. */
export interface DelegatedKey {
  agent: TestAgent
  privateKey: CryptoKey
  jwk: JWK
  thumbprint: string
  delegation: string
}

/** Options to break one delegation rule. */
export interface DelegationOptions {
  iat?: number
  exp?: number
  typ?: string
  iss?: string
  kid?: string
  /** Extra members for `cnf.jwk`, such as a private `d`. */
  cnfExtra?: Record<string, unknown>
  /** Sign with this key instead of the agent's root key. */
  signWith?: CryptoKey
}

/** Makes a delegated key, and a delegation for it signed by the agent's root key. */
export async function delegate(
  agent: TestAgent,
  options?: DelegationOptions,
): Promise<DelegatedKey> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true })
  const jwk = await exportJWK(publicKey)
  const now = Math.floor(Date.now() / 1000)
  const delegation = await new SignJWT({ cnf: { jwk: { ...jwk, ...options?.cnfExtra } } })
    .setProtectedHeader({
      alg: agent.rootAlg,
      typ: options?.typ ?? 'poppy-delegation+jwt',
      kid: options?.kid ?? (agent.rootJwk.kid as string),
    })
    .setIssuer(options?.iss ?? agent.clientId)
    .setIssuedAt(options?.iat ?? now)
    .setExpirationTime(options?.exp ?? now + 3600)
    .setJti(crypto.randomUUID())
    .sign(options?.signWith ?? agent.rootPrivate)
  return { agent, privateKey, jwk, thumbprint: await calculateJwkThumbprint(jwk), delegation }
}

/** What a Session JWT says. Each option can break one rule. */
export interface SessionJwtOptions {
  method: string
  url: string
  /** Defaults to {@link COMPANY_ID}. */
  aud?: string
  sid?: string
  sub?: string
  agentId?: string
  /** Computes `ath` from it, and sends it as a Bearer token. */
  accessToken?: string
  /** Overrides `ath`. */
  ath?: string
  iat?: number
  typ?: string
  kid?: string
  jti?: string
  iss?: string
  noDelegation?: boolean
  signWith?: CryptoKey
}

/** Signs a Session JWT with a delegated key. */
export async function sessionJwt(key: DelegatedKey, o: SessionJwtOptions): Promise<string> {
  const claims: Record<string, unknown> = {
    sid: o.sid ?? 'Yx2b7Qd_Kp8mR3vT1nWc4A',
    sub: o.sub ?? 'usr_Q7c1vK',
    htm: o.method,
    htu: o.url.split(/[?#]/)[0],
    jti: o.jti ?? crypto.randomUUID(),
  }
  if (o.agentId) claims.agent_id = o.agentId
  if (o.ath !== undefined) claims.ath = o.ath
  else if (o.accessToken) claims.ath = await sha256b64url(o.accessToken)
  const header: Record<string, unknown> = {
    typ: o.typ ?? 'poppy-session+jwt',
    alg: 'ES256',
    kid: o.kid ?? key.thumbprint,
  }
  if (!o.noDelegation) header.poppy_dlg = key.delegation
  return new SignJWT(claims)
    .setProtectedHeader(header as { alg: string })
    .setIssuer(o.iss ?? key.agent.clientId)
    .setAudience(o.aud ?? COMPANY_ID)
    .setIssuedAt(o.iat ?? Math.floor(Date.now() / 1000))
    .sign(o.signWith ?? key.privateKey)
}

/** Options for the headers and request helpers. */
export interface PoppyRequestOptions extends SessionJwtOptions {
  /** `Poppy-Version`. `null` leaves it out. Defaults to `1.0`. */
  version?: string | null
  /** `Poppy-Extensions`. */
  extensions?: string
  /** Use the DPoP scheme for the access token. */
  dpop?: boolean
  headers?: Record<string, string>
  body?: string
}

/** The headers a Personal Agent sends: `Poppy-Session`, `Poppy-Version`, and the access token. */
export async function sessionHeaders(
  key: DelegatedKey,
  o: PoppyRequestOptions,
): Promise<Record<string, string>> {
  const headers: Record<string, string> = { 'poppy-session': await sessionJwt(key, o) }
  if (o.version !== null) headers['poppy-version'] = o.version ?? '1.0'
  if (o.extensions !== undefined) headers['poppy-extensions'] = o.extensions
  if (o.accessToken) headers.authorization = `${o.dpop ? 'DPoP' : 'Bearer'} ${o.accessToken}`
  return { ...headers, ...o.headers }
}

/** A request as a Personal Agent sends it. */
export async function poppyRequest(key: DelegatedKey, o: PoppyRequestOptions): Promise<Request> {
  const headers = await sessionHeaders(key, o)
  if (o.body !== undefined) headers['content-type'] ??= 'application/json'
  return new Request(o.url, {
    method: o.method,
    headers,
    ...(o.body !== undefined ? { body: o.body } : {}),
  })
}

/** An unsigned JWT access token with these claims, for tests where the token isn't validated. */
export function fakeAccessToken(claims: Record<string, unknown>): string {
  const enc = (v: unknown) =>
    encodeBase64(new TextEncoder().encode(JSON.stringify(v)))
      .replace(/=+$/, '')
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
  return `${enc({ alg: 'RS256', typ: 'at+jwt' })}.${enc(claims)}.c2ln`
}

/** A Web Bot Auth operator: an Ed25519 key in a key directory, and a fetch that serves it. */
export interface TestOperator extends TestServer {
  origin: string
  directoryUrl: string
  privateKey: CryptoKey
  jwk: JWK
  /** The key's JWK thumbprint, used as `keyid`. */
  keyid: string
}

/** Creates an operator with an Ed25519 key at `{origin}/.well-known/http-message-signatures-directory`. */
export async function createTestOperator(options?: { origin?: string }): Promise<TestOperator> {
  const origin = options?.origin ?? 'https://operator.example'
  const pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair
  const exported = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey
  const jwk: JWK = { kty: 'OKP', crv: 'Ed25519', x: exported.x! }
  const keyid = await calculateJwkThumbprint(jwk)
  const directoryUrl = `${origin}${DIRECTORY_PATH}`
  const docs = new Map<string, TestDocument>([
    [directoryUrl, { body: { keys: [{ ...jwk, kid: keyid }] } }],
  ])
  return { ...server(docs), origin, directoryUrl, privateKey: pair.privateKey, jwk, keyid }
}

/** Options for {@link signWebBotAuth}. */
export interface WebBotAuthSignOptions {
  /** Covered components. Defaults to `@authority`, `signature-agent`, `poppy-session` and `authorization` when present. */
  components?: string[]
  created?: number
  /** Defaults to `created + 60`. `null` leaves it out. */
  expires?: number | null
  tag?: string
  nonce?: string
  label?: string
  keyid?: string
  /** Send `Signature-Agent` as a Dictionary (`agent1="…"`), covered with `;key="agent1"`. Defaults to false. */
  dictionary?: boolean
  /** Leave `Signature-Agent` out. */
  noSignatureAgent?: boolean
  /** The URL the signature covers, when it differs from `request.url`. */
  url?: string
}

/** Returns a copy of `request` signed by the operator with Web Bot Auth. */
export async function signWebBotAuth(
  operator: TestOperator,
  request: Request,
  o?: WebBotAuthSignOptions,
): Promise<Request> {
  const headers = new Headers(request.headers)
  const created = o?.created ?? Math.floor(Date.now() / 1000)
  if (!o?.noSignatureAgent) {
    headers.set(
      'signature-agent',
      o?.dictionary ? `agent1="${operator.origin}"` : `"${operator.origin}"`,
    )
  }
  const names = o?.components ?? [
    '@authority',
    ...(o?.noSignatureAgent ? [] : ['signature-agent']),
    ...['poppy-session', 'authorization'].filter((h) => headers.has(h)),
  ]
  const components: Item[] = names.map((name) => {
    const params: Parameters = new Map()
    if (name === 'signature-agent' && o?.dictionary)
      params.set('key', { type: 'string', value: 'agent1' })
    return { kind: 'item', value: { type: 'string', value: name }, params }
  })
  const params: Parameters = new Map()
  params.set('created', { type: 'integer', value: created })
  if (o?.expires !== null)
    params.set('expires', { type: 'integer', value: o?.expires ?? created + 60 })
  params.set('keyid', { type: 'string', value: o?.keyid ?? operator.keyid })
  params.set('alg', { type: 'string', value: 'ed25519' })
  if (o?.nonce) params.set('nonce', { type: 'string', value: o.nonce })
  params.set('tag', { type: 'string', value: o?.tag ?? 'web-bot-auth' })
  const input: InnerList = { kind: 'inner', items: components, params }
  const base = signatureBase(
    { components, input },
    { method: request.method, url: new URL(o?.url ?? request.url), headers },
  )
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'Ed25519' },
      operator.privateKey,
      new TextEncoder().encode(base),
    ),
  )
  const label = o?.label ?? 'sig1'
  headers.set('signature-input', `${label}=${serializeInnerList(input)}`)
  headers.set('signature', `${label}=:${encodeBase64(sig)}:`)
  return new Request(request, { headers })
}
