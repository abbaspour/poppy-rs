/**
 * Decoding a `Poppy-Session` JWT without verifying it (Poppy 1.0 §5.2).
 *
 * > [!WARNING]\
 * > Decoded claims are the agent's say-so. Don't use them to attribute a request, for ownership, or
 * > for access to state (§5.3); use {@link verify.verifyPoppyRequest} for that.
 *
 * @module
 */
import { PoppyClaimValidationFailed, PoppySessionInvalid } from './errors.js'
import { unverifiedHeader, unverifiedPayload } from './lib/util.js'

/** The Session JWT's JOSE header (§5.2). */
export interface SessionHeader {
  typ: string
  alg: 'ES256'
  /** The delegated key's JWK thumbprint (RFC 7638). */
  kid: string
  /** The delegation, in compact form. */
  poppy_dlg?: string
  [parameter: string]: unknown
}

/** The Session JWT's claims (§5.2). */
export interface SessionClaims {
  /** The Personal Agent's `client_id`. */
  iss: string
  /** The Company identifier. */
  aud: string
  /** The Session ID. */
  sid: string
  /** The User ID for this Company (pairwise). */
  sub: string
  /** The optional Agent ID. */
  agent_id?: string
  htm: string
  htu: string
  iat: number
  jti: string
  /** base64url SHA-256 of the access token, when the request carries one. */
  ath?: string
  [claim: string]: unknown
}

/** A decoded Session JWT. */
export interface DecodedSessionJwt {
  header: SessionHeader
  claims: SessionClaims
}

/** Session and Conversation IDs: 1–256 URL-safe base64 characters (§8.2). */
export const ID_PATTERN: RegExp = /^[A-Za-z0-9_-]{1,256}$/

/** Whether a `typ` value names `expected`, ignoring case and an `application/` prefix (RFC 7515 §4.1.9). */
export function typIs(value: unknown, expected: string): boolean {
  if (typeof value !== 'string') return false
  const v = value.toLowerCase()
  return v === expected || v === `application/${expected}`
}

function claimFail(claim: string, reason: string, message: string): never {
  throw new PoppyClaimValidationFailed(message, { claim, reason })
}

function nonEmpty(claims: Record<string, unknown>, name: string): string {
  const v = claims[name]
  if (v === undefined) claimFail(name, 'missing', `the Session JWT has no ${name}`)
  if (typeof v !== 'string' || v === '')
    claimFail(name, 'invalid', `${name} must be a non-empty string`)
  return v
}

/**
 * Decodes a Session JWT and checks its shape: the JOSE header (`typ`, `alg`, `kid`) and the type of
 * every claim. Doesn't verify anything else. Throws {@link errors.PoppySessionInvalid} or
 * {@link errors.PoppyClaimValidationFailed}.
 *
 * @param jwt The `Poppy-Session` header value.
 */
export function decodePoppySession(jwt: string): DecodedSessionJwt {
  const value = jwt.trim()
  if (value.split('.').length !== 3)
    throw new PoppySessionInvalid('Poppy-Session is not a compact JWS', { reason: 'invalid' })
  const header = unverifiedHeader(value)
  if (!header)
    throw new PoppySessionInvalid("the Session JWT's header isn't a JSON object", {
      reason: 'invalid',
    })
  if (!typIs(header.typ, 'poppy-session+jwt')) {
    throw new PoppySessionInvalid("the Session JWT's typ isn't poppy-session+jwt", {
      reason: 'invalid',
      claim: 'typ',
    })
  }
  if (header.alg !== 'ES256') {
    throw new PoppySessionInvalid("the Session JWT's alg must be ES256", {
      reason: 'invalid',
      claim: 'alg',
    })
  }
  if (typeof header.kid !== 'string' || header.kid === '') {
    throw new PoppySessionInvalid('the Session JWT has no kid', { reason: 'missing', claim: 'kid' })
  }
  if (header.poppy_dlg !== undefined && typeof header.poppy_dlg !== 'string') {
    throw new PoppySessionInvalid('poppy_dlg must be a compact JWS', {
      reason: 'invalid',
      claim: 'poppy_dlg',
    })
  }

  const claims = unverifiedPayload(value)
  if (!claims)
    throw new PoppySessionInvalid("the Session JWT's payload isn't a JSON object", {
      reason: 'invalid',
    })
  nonEmpty(claims, 'iss')
  if (claims.aud === undefined) claimFail('aud', 'missing', 'the Session JWT has no aud')
  if (typeof claims.aud !== 'string')
    claimFail('aud', 'invalid', 'aud must be a single string (§10.4)')
  const sid = nonEmpty(claims, 'sid')
  if (!ID_PATTERN.test(sid))
    claimFail('sid', 'invalid', 'sid must be 1-256 URL-safe base64 characters (§8.2)')
  nonEmpty(claims, 'sub')
  if (
    claims.agent_id !== undefined &&
    (typeof claims.agent_id !== 'string' || claims.agent_id === '')
  ) {
    claimFail('agent_id', 'invalid', 'agent_id must be a non-empty string')
  }
  nonEmpty(claims, 'htm')
  nonEmpty(claims, 'htu')
  if (claims.iat === undefined) claimFail('iat', 'missing', 'the Session JWT has no iat')
  if (typeof claims.iat !== 'number' || !Number.isFinite(claims.iat))
    claimFail('iat', 'invalid', 'iat must be a number')
  nonEmpty(claims, 'jti')
  if (claims.ath !== undefined && typeof claims.ath !== 'string')
    claimFail('ath', 'invalid', 'ath must be a string')

  return { header: header as SessionHeader, claims: claims as SessionClaims }
}
