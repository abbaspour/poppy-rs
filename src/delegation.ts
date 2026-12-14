/**
 * Verifying the delegation a Session JWT carries in `poppy_dlg` (Poppy 1.0 §5.2, "Delegated keys").
 *
 * @internal
 * @module
 */
import { type JWK, calculateJwkThumbprint, compactVerify, importJWK } from 'jose'
import { internals, type CachedDelegation } from './agent/internal.js'
import type { AgentResolver, ResolvedAgent } from './agent/resolver.js'
import { typIs } from './decode.js'
import { AgentMetadataError, PoppyDelegationInvalid } from './errors.js'
import { isObject, parseJsonObject, sha256hex, unverifiedHeader } from './lib/util.js'

const MAX_LIFETIME = 24 * 60 * 60

/** What a verified delegation vouches for. */
export interface DelegationInfo {
  /** The key in `jwks_uri` that signed the delegation. */
  kid: string
  alg: 'ES256' | 'PS384'
  iat: number
  exp: number
  jti?: string
  /** The delegated public key (`cnf.jwk`). */
  jwk: JWK
  /** Its RFC 7638 thumbprint, which the Session JWT's `kid` must equal. */
  jkt: string
}

function fail(message: string, reason: string, claim?: string): never {
  throw new PoppyDelegationInvalid(message, { reason, ...(claim ? { claim } : {}) })
}

function checkKeyUse(jwk: JWK, alg: string): void {
  if (jwk.use !== undefined && jwk.use !== 'sig')
    fail("the delegation's signing key isn't for signatures", 'invalid', 'kid')
  if (jwk.key_ops !== undefined && !jwk.key_ops.includes('verify')) {
    fail("the delegation's signing key doesn't allow verify", 'invalid', 'kid')
  }
  if (jwk.alg !== undefined && jwk.alg !== alg)
    fail(`the delegation's signing key is for ${jwk.alg}, not ${alg}`, 'mismatch', 'alg')
}

function isP256PublicJwk(jwk: unknown): jwk is JWK {
  return (
    isObject(jwk) &&
    jwk.kty === 'EC' &&
    jwk.crv === 'P-256' &&
    typeof jwk.x === 'string' &&
    typeof jwk.y === 'string' &&
    !('d' in jwk)
  )
}

/**
 * Verifies a delegation for `iss` and returns what it vouches for, with the agent it was resolved
 * from.
 *
 * Steps (§5.2): find the key in `jwks_uri` named by `kid` and verify the signature; check `typ`,
 * `iss`, that it hasn't expired, and that `exp` is at most 24 hours after `iat`.
 */
export async function verifyDelegation(
  compact: string,
  iss: string,
  agents: AgentResolver,
  now: number,
  clockTolerance: number,
): Promise<{ delegation: DelegationInfo; agent: ResolvedAgent }> {
  const header = unverifiedHeader(compact)
  if (!header) fail('the delegation is not a compact JWS', 'invalid')
  const h = header!
  if (!typIs(h.typ, 'poppy-delegation+jwt'))
    fail("the delegation's typ isn't poppy-delegation+jwt", 'invalid', 'typ')
  if (h.alg !== 'ES256' && h.alg !== 'PS384')
    fail("the delegation's alg must be ES256 or PS384", 'invalid', 'alg')
  if (typeof h.kid !== 'string' || h.kid === '') fail('the delegation has no kid', 'missing', 'kid')
  if (h.crit !== undefined)
    fail(
      'the delegation has crit header parameters this resource does not understand',
      'invalid',
      'crit',
    )
  const alg = h.alg as 'ES256' | 'PS384'
  const kid = h.kid as string

  // 1. the key in the agent's jwks_uri named by kid
  let agent: ResolvedAgent
  let jwk: JWK
  try {
    ;({ agent, jwk } = await agents.resolveKey(iss, kid))
  } catch (err) {
    if (err instanceof AgentMetadataError) throw err
    throw new AgentMetadataError(`could not resolve the agent's keys: ${String(err)}`, {
      cause: err,
    })
  }

  const cache = internals.get(agents)?.delegations
  const cacheKey = cache && cache.max > 0 ? await sha256hex(compact) : undefined
  const signer = JSON.stringify([jwk.kty, jwk.crv, jwk.x, jwk.y, jwk.n, jwk.e])
  let info: CachedDelegation | undefined = cacheKey ? cache!.get(cacheKey) : undefined
  // a cached copy is only good while the same key is still in the agent's current key set
  if (info && (info.iss !== iss || info.kid !== kid || info.signer !== signer)) info = undefined

  if (!info) {
    checkKeyUse(jwk, alg)
    let payload: Record<string, unknown> | undefined
    try {
      const key = await importJWK(jwk, alg)
      const result = await compactVerify(compact, key, { algorithms: [alg] })
      payload = parseJsonObject(result.payload)
    } catch (err) {
      throw new PoppyDelegationInvalid("the delegation's signature doesn't verify", {
        cause: err,
        reason: 'check_failed',
      })
    }
    if (!payload) fail("the delegation's payload isn't a JSON object", 'invalid')
    const p = payload!
    // 2. iss, expiry, and a lifetime of at most 24 hours
    if (p.iss !== iss) fail("the delegation's iss isn't the Session JWT's iss", 'mismatch', 'iss')
    if (typeof p.iat !== 'number' || !Number.isFinite(p.iat))
      fail('the delegation has no iat', 'missing', 'iat')
    if (typeof p.exp !== 'number' || !Number.isFinite(p.exp))
      fail('the delegation has no exp', 'missing', 'exp')
    const iat = p.iat as number
    const exp = p.exp as number
    if (exp - iat > MAX_LIFETIME)
      fail('the delegation lasts more than 24 hours', 'check_failed', 'exp')
    if (exp <= iat) fail("the delegation's exp isn't after its iat", 'check_failed', 'exp')
    const cnf = p.cnf
    if (!isObject(cnf) || !isObject(cnf.jwk))
      fail('the delegation has no cnf.jwk', 'missing', 'cnf')
    const cnfJwk = (cnf as { jwk: Record<string, unknown> }).jwk
    if ('d' in cnfJwk) fail("the delegation's cnf.jwk contains a private key", 'invalid', 'cnf')
    // the Session JWT is ES256, so the delegated key is a P-256 key
    if (!isP256PublicJwk(cnfJwk))
      fail("the delegation's cnf.jwk isn't a P-256 public key", 'invalid', 'cnf')
    const pub: JWK = { kty: 'EC', crv: 'P-256', x: cnfJwk.x as string, y: cnfJwk.y as string }
    info = {
      iss,
      kid,
      signer,
      alg,
      iat,
      exp,
      ...(typeof p.jti === 'string' ? { jti: p.jti } : {}),
      cnf: pub,
      jkt: await calculateJwkThumbprint(pub),
    }
    if (cacheKey) cache!.set(cacheKey, info)
  }

  if (info.exp <= now - clockTolerance) fail('the delegation has expired', 'expired', 'exp')
  if (info.iat > now + clockTolerance)
    fail("the delegation's iat is in the future", 'check_failed', 'iat')

  const delegation: DelegationInfo = {
    kid: info.kid,
    alg: info.alg,
    iat: info.iat,
    exp: info.exp,
    jwk: info.cnf,
    jkt: info.jkt,
    ...(info.jti !== undefined ? { jti: info.jti } : {}),
  }
  return { delegation, agent: agent! }
}
