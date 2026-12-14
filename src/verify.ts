/**
 * Verifying a request's `Poppy-Session` header (Poppy 1.0 §5.3), framework-free.
 *
 * @example
 *
 * ```ts
 * import { createAgentResolver, errorResponse, verifyPoppyRequest } from '@abbaspour/poppy-rs'
 *
 * const agents = createAgentResolver()
 *
 * export default {
 *   async fetch(request: Request) {
 *     const result = await verifyPoppyRequest(request, { audience: 'https://auth.shop.example/', agents })
 *     if (result.state === 'rejected') return errorResponse(result.error)
 *     if (result.state === 'verified') console.log(result.session.clientId, result.session.mode)
 *     // …
 *   },
 * }
 * ```
 *
 * @module
 */
import { compactVerify, importJWK } from 'jose'
import { type AgentPolicy, isAllowed, isBlocked, validatePolicy } from './agent/policy.js'
import type { AgentResolver, ClientMetadata, Provenance } from './agent/resolver.js'
import { internals } from './agent/internal.js'
import {
  type DecodedSessionJwt,
  type SessionClaims,
  type SessionHeader,
  decodePoppySession,
} from './decode.js'
import { type DelegationInfo, verifyDelegation } from './delegation.js'
import {
  PoppyAccessTokenBindingFailed,
  PoppyAgentRefused,
  PoppyClaimValidationFailed,
  PoppyDelegationInvalid,
  PoppyError,
  PoppyOperatorSignatureInvalid,
  PoppyReplayed,
  PoppySessionEnded,
  PoppySessionInvalid,
  PoppyVersionUnsupported,
} from './errors.js'
import { epoch, sha256b64url, sha256hex, unverifiedPayload, validateSeconds } from './lib/util.js'
import {
  type ExtensionDeclaration,
  type PoppyVersion,
  isCompatibleVersion,
  parsePoppyExtensions,
  parsePoppyVersion,
} from './version.js'
import type { OperatorSignature } from './wba/types.js'
import {
  type WebBotAuthOptions,
  validateWebBotAuthOptions,
  verifyWebBotAuth,
} from './wba/web-bot-auth.js'

/** How the access token is tied to the Session's agent (§5.3 step 3). */
export interface AccessTokenOptions {
  /**
   * Returns the `client_id` the access token was issued to, so it can be compared with the Session
   * JWT's `iss`. Return `null` to skip the comparison for this token, for example for a token type
   * your authorization server issues to another client on purpose.
   *
   * Defaults to the token's `client_id` claim, or else `azp`, read from a JWT access token
   * **without verifying it**. That's safe for this comparison only because the access token
   * middleware that runs after this one still has to accept the token. Opaque tokens need a
   * callback, for example one that uses token introspection (RFC 7662). When the default can't tell,
   * the request is refused.
   */
  clientIdOf?: (
    token: string,
    request: Request,
  ) => string | null | undefined | Promise<string | null | undefined>
}

/**
 * The optional `jti` replay check (§5.3 "A Company MAY reject a reused `jti`"). Return true when
 * `key` was already recorded (a replay). Otherwise record it for `ttlSeconds` and return false.
 * Atomic insert-if-absent stores are best; Workers KV is only best-effort.
 */
export type ReplayCheck = (key: string, ttlSeconds: number) => Promise<boolean>

/** What the application knows about a Session it has seen before (§5.3 step 4, §5.5). */
export interface SessionRecordState {
  /** The Company ended this Session: the request gets `session_ended`. */
  ended?: boolean
  /**
   * The `agent_id` the Session started with (`null` for none). A request with a different one is
   * refused: every Session JWT of a Session has the same `sub` and `agent_id` (§5.2).
   */
  agentId?: string | null
}

/**
 * Looks up the Session by `client_id`, `sid` and User ID (§5.3 step 4). Return `null` or nothing
 * for a Session you haven't seen. It is only a check: record the Session after verification
 * succeeds, in your own code.
 */
export type SessionLookup = (
  session: VerifiedPoppySession,
  request: Request,
) => Promise<SessionRecordState | null | undefined | void>

/** Options for {@link verifyPoppyRequest}. */
export interface VerifyPoppyRequestOptions {
  /**
   * The Company identifier the Session JWT's `aud` must equal, character for character: the
   * issuer, or `https://{organization.domain}` (§3.2). Required in `verify` mode. A list accepts any
   * of them, for a platform that hosts several Companies.
   */
  audience?: string | readonly string[]
  /** Fetches and caches agents' metadata and keys. Required in `verify` mode. */
  agents?: AgentResolver
  /**
   * `verify` (the default) runs every check. `decode` only decodes the header and checks its shape,
   * for logging, analytics, or behind a gateway that has already verified the request. Decoded
   * sessions have `verified: false` and must not be used to attribute a request (§5.3).
   */
  mode?: 'verify' | 'decode'
  /**
   * The public URL the agent used, for `htu` and Web Bot Auth. Build it from configuration, not
   * from the `Host` header (guides). A string or URL is a public origin, optionally with a path
   * prefix that a gateway strips (`https://api.example.com/v1`); a function returns the full URL.
   * Defaults to `request.url`.
   */
  publicUrl?: string | URL | ((request: Request) => string | URL)
  /** How old `iat` may be, in seconds (§5.3 step 2). Defaults to 60. */
  iatWindow?: number
  /** Clock skew allowed on `iat` and the delegation's `exp`, in seconds. Defaults to 30. */
  clockTolerance?: number
  /**
   * The Poppy versions this resource serves, as `major.minor`. A request's `Poppy-Version` must be
   * compatible with one of them (§3.4). Defaults to `['1.0']`.
   */
  versions?: readonly string[]
  /** Which agents to accept. */
  policy?: AgentPolicy
  /** How the access token is tied to the Session's agent. */
  accessToken?: AccessTokenOptions
  /** Optional `jti` replay check. */
  replay?: ReplayCheck
  /** Optional Session lookup, for ended Sessions and `agent_id` continuity. */
  sessions?: SessionLookup
  /** Opt in to verifying the operator's Web Bot Auth signature. */
  webBotAuth?: WebBotAuthOptions
  /** The time to verify at. Defaults to now. */
  currentDate?: Date
}

interface PoppySessionBase {
  /** The Personal Agent's `client_id` (`iss`). */
  clientId: string
  /** The User ID for this Company (`sub`): pairwise and opaque, not an account ID. */
  userId: string
  /** The Session ID (`sid`). */
  sessionId: string
  /** The optional Agent ID (`agent_id`). */
  agentId?: string
  /**
   * `signed-in` when the request carries an access token (bound by `ath` once verified), otherwise
   * `signed-out` (§5). This library doesn't validate the access token itself.
   */
  mode: 'signed-in' | 'signed-out'
  /** Extensions declared in `Poppy-Extensions`. */
  extensions: ReadonlyMap<string, ExtensionDeclaration>
  /** The raw access token from `Authorization`, when there is one. Not validated here. */
  accessToken?: string
  header: SessionHeader
  claims: SessionClaims
}

/** A Session whose header passed every check. */
export interface VerifiedPoppySession extends PoppySessionBase {
  verified: true
  version: PoppyVersion
  agent: { metadata: ClientMetadata; provenance: Provenance }
  delegation: DelegationInfo
  /** The Web Bot Auth result, when `webBotAuth` is on. */
  operator?: OperatorSignature
}

/** A Session decoded in `decode` mode. Nothing about it is verified. */
export interface DecodedPoppySession extends PoppySessionBase {
  verified: false
  version?: PoppyVersion
}

export type PoppySession = VerifiedPoppySession | DecodedPoppySession

/** The outcome of {@link verifyPoppyRequest}. */
export type PoppyResult =
  | { state: 'absent' }
  | { state: 'verified'; session: VerifiedPoppySession }
  | { state: 'decoded'; session: DecodedPoppySession }
  | { state: 'rejected'; error: PoppyError }

/** The access token in `Authorization`, for the `Bearer` and `DPoP` schemes (§4.5). */
export function accessTokenOf(request: Request): string | undefined {
  const auth = request.headers.get('authorization')
  if (!auth) return undefined
  const m = /^(?:Bearer|DPoP) +(\S+)$/i.exec(auth.trim())
  return m?.[1]
}

/** The public URL of a request, as {@link VerifyPoppyRequestOptions.publicUrl} describes. */
export function publicUrlOf(
  request: Request,
  publicUrl: VerifyPoppyRequestOptions['publicUrl'],
): URL {
  const actual = new URL(request.url)
  if (publicUrl === undefined) return actual
  if (typeof publicUrl === 'function') return new URL(publicUrl(request))
  const base = new URL(publicUrl)
  const prefix = base.pathname.replace(/\/+$/, '')
  return new URL(`${prefix}${actual.pathname}${actual.search}`, base.origin)
}

/** RFC 9449 §4.3: compare without query and fragment, after normalization. */
function sameHtu(htu: string, target: URL): boolean {
  try {
    const a = new URL(htu)
    return (
      a.protocol === target.protocol && a.host === target.host && a.pathname === target.pathname
    )
  } catch {
    return false
  }
}

function defaultClientIdOf(token: string): string | undefined {
  const p = unverifiedPayload(token)
  if (!p) return undefined
  if (typeof p.client_id === 'string') return p.client_id
  if (typeof p.azp === 'string') return p.azp
  return undefined
}

const parsedVersions = new WeakMap<readonly string[], PoppyVersion[]>()

function servedVersions(versions: readonly string[]): PoppyVersion[] {
  let parsed = parsedVersions.get(versions)
  if (!parsed) {
    parsed = versions.map((v) => {
      const p = parsePoppyVersion(v)
      if (!p)
        throw new TypeError(
          `"versions" has an invalid version ${JSON.stringify(v)}; use major.minor`,
        )
      return p
    })
    parsedVersions.set(versions, parsed)
  }
  return parsed
}

const DEFAULT_VERSIONS: readonly string[] = Object.freeze(['1.0'])

/**
 * Checks options and throws `TypeError` for a misconfiguration. {@link verifyPoppyRequest} calls it;
 * call it yourself to fail at startup.
 */
export function validateVerifyOptions(options: VerifyPoppyRequestOptions): void {
  if (typeof options !== 'object' || options === null)
    throw new TypeError('options must be an object')
  const mode = options.mode ?? 'verify'
  if (mode !== 'verify' && mode !== 'decode')
    throw new TypeError('"mode" must be "verify" or "decode"')
  if (mode === 'verify') {
    const aud = options.audience
    const ok =
      typeof aud === 'string'
        ? aud !== ''
        : Array.isArray(aud) &&
          aud.length > 0 &&
          aud.every((a) => typeof a === 'string' && a !== '')
    if (!ok)
      throw new TypeError('"audience" must be the Company identifier, a non-empty string or list')
    if (!options.agents || !internals.has(options.agents)) {
      throw new TypeError('"agents" must be a resolver from createAgentResolver()')
    }
  }
  if (options.iatWindow !== undefined) validateSeconds('iatWindow', options.iatWindow)
  if (options.clockTolerance !== undefined)
    validateSeconds('clockTolerance', options.clockTolerance)
  servedVersions(options.versions ?? DEFAULT_VERSIONS)
  validatePolicy(options.policy)
  validateWebBotAuthOptions(options.webBotAuth)
  for (const k of ['replay', 'sessions'] as const) {
    if (options[k] !== undefined && typeof options[k] !== 'function')
      throw new TypeError(`"${k}" must be a function`)
  }
  if (
    options.accessToken?.clientIdOf !== undefined &&
    typeof options.accessToken.clientIdOf !== 'function'
  ) {
    throw new TypeError('"accessToken.clientIdOf" must be a function')
  }
}

function base(decoded: DecodedSessionJwt, request: Request, accessToken: string | undefined) {
  const { claims, header } = decoded
  return {
    clientId: claims.iss,
    userId: claims.sub,
    sessionId: claims.sid,
    ...(claims.agent_id !== undefined ? { agentId: claims.agent_id } : {}),
    mode: accessToken !== undefined ? ('signed-in' as const) : ('signed-out' as const),
    extensions: parsePoppyExtensions(request.headers.get('poppy-extensions')),
    ...(accessToken !== undefined ? { accessToken } : {}),
    header,
    claims,
  }
}

async function verifySession(
  request: Request,
  jwt: string,
  options: VerifyPoppyRequestOptions,
): Promise<
  | { state: 'verified'; session: VerifiedPoppySession }
  | { state: 'decoded'; session: DecodedPoppySession }
> {
  const decoded = decodePoppySession(jwt)
  const { claims, header } = decoded
  const version = parsePoppyVersion(request.headers.get('poppy-version'))
  const accessToken = accessTokenOf(request)

  if ((options.mode ?? 'verify') === 'decode') {
    return {
      state: 'decoded',
      session: {
        ...base(decoded, request, accessToken),
        verified: false,
        ...(version ? { version } : {}),
      },
    }
  }

  const agents = options.agents!
  const now = epoch(options.currentDate ?? new Date())
  const iatWindow = options.iatWindow ?? 60
  const tolerance = options.clockTolerance ?? 30
  const iss = claims.iss

  // Refuse a blocked agent before fetching anything. `iss` isn't verified yet, which is fine for refusing.
  if (await isBlocked(options.policy, iss, request)) {
    throw new PoppyAgentRefused('this Personal Agent is not accepted here', {
      reason: 'blocked',
      claim: 'iss',
    })
  }

  // §5.2: a Session JWT without a delegation is rejected, including one signed directly with a jwks_uri key
  if (header.poppy_dlg === undefined) {
    throw new PoppyDelegationInvalid('the Session JWT has no delegation in poppy_dlg', {
      reason: 'missing',
      claim: 'poppy_dlg',
    })
  }
  const { delegation, agent } = await verifyDelegation(
    header.poppy_dlg,
    iss,
    agents,
    now,
    tolerance,
  )

  // §5.2 step 3: verify with cnf.jwk, and kid is that key's thumbprint
  if (header.kid !== delegation.jkt) {
    throw new PoppySessionInvalid("kid isn't the delegated key's thumbprint", {
      reason: 'mismatch',
      claim: 'kid',
    })
  }
  try {
    const key = await importJWK(delegation.jwk, 'ES256')
    await compactVerify(jwt.trim(), key, { algorithms: ['ES256'] })
  } catch (err) {
    throw new PoppySessionInvalid(
      "the Session JWT's signature doesn't verify with the delegated key",
      {
        cause: err,
        reason: 'check_failed',
      },
    )
  }

  // §3.4: an endpoint that verifies the Session header also checks Poppy-Version
  const served = servedVersions(options.versions ?? DEFAULT_VERSIONS)
  if (!version || !served.some((v) => isCompatibleVersion(v, version))) {
    throw new PoppyVersionUnsupported(
      `this resource serves Poppy ${served.map((v) => v.raw).join(', ')}`,
      { reason: version ? 'mismatch' : 'missing' },
    )
  }

  // §5.3 step 2
  const audiences = typeof options.audience === 'string' ? [options.audience] : options.audience!
  if (!audiences.includes(claims.aud)) {
    throw new PoppyClaimValidationFailed(`aud must be ${audiences.join(' or ')}`, {
      claim: 'aud',
      reason: 'check_failed',
    })
  }
  if (claims.htm !== request.method) {
    throw new PoppyClaimValidationFailed(`htm doesn't match the request method ${request.method}`, {
      claim: 'htm',
      reason: 'check_failed',
    })
  }
  const target = publicUrlOf(request, options.publicUrl)
  if (!sameHtu(claims.htu, target)) {
    throw new PoppyClaimValidationFailed("htu doesn't match the request URL", {
      claim: 'htu',
      reason: 'check_failed',
    })
  }
  if (claims.iat < now - iatWindow - tolerance || claims.iat > now + tolerance) {
    throw new PoppyClaimValidationFailed('iat is outside the acceptance window; check the clock', {
      claim: 'iat',
      reason: 'check_failed',
    })
  }

  // §5.3 step 3: ath covers the access token, the token was issued to iss, and ath is absent without one
  if (accessToken !== undefined) {
    if (claims.ath === undefined) {
      throw new PoppyAccessTokenBindingFailed(
        'the request carries an access token but the Session JWT has no ath',
        {
          claim: 'ath',
          reason: 'missing',
        },
      )
    }
    if (claims.ath !== (await sha256b64url(accessToken))) {
      throw new PoppyAccessTokenBindingFailed("ath doesn't match the access token", {
        claim: 'ath',
        reason: 'mismatch',
      })
    }
    const clientIdOf = options.accessToken?.clientIdOf
    const tokenClient = clientIdOf
      ? await clientIdOf(accessToken, request)
      : defaultClientIdOf(accessToken)
    if (tokenClient === undefined) {
      throw new PoppyAccessTokenBindingFailed(
        "can't tell which client the access token was issued to; set accessToken.clientIdOf",
        { claim: 'client_id', reason: 'missing' },
      )
    }
    if (tokenClient !== null && tokenClient !== iss) {
      throw new PoppyAccessTokenBindingFailed(
        "the access token was issued to another client than the Session's",
        {
          claim: 'client_id',
          reason: 'mismatch',
        },
      )
    }
  } else if (claims.ath !== undefined) {
    throw new PoppyAccessTokenBindingFailed('ath is present but the request has no access token', {
      claim: 'ath',
      reason: 'unexpected',
    })
  }

  // opt-in: the operator's Web Bot Auth signature, which must cover poppy-session and authorization (§5.3)
  let operator: OperatorSignature | undefined
  if (options.webBotAuth) {
    operator = await verifyWebBotAuth(request, {
      ...options.webBotAuth,
      agents,
      url: target,
      coverWhenPresent: ['poppy-session', 'authorization'],
      ...(options.currentDate ? { currentDate: options.currentDate } : {}),
    })
    if (!operator.verified && options.webBotAuth.required) {
      throw new PoppyOperatorSignatureInvalid(`operator signature: ${operator.message}`, {
        reason: operator.reason,
      })
    }
  }

  if (
    !(await isAllowed(
      options.policy,
      { clientId: iss, metadata: agent.metadata, ...(operator ? { operator } : {}) },
      request,
    ))
  ) {
    throw new PoppyAgentRefused('this Personal Agent is not accepted here', {
      reason: 'not_allowed',
      claim: 'iss',
    })
  }

  const session: VerifiedPoppySession = {
    ...base(decoded, request, accessToken),
    verified: true,
    version,
    agent: { metadata: agent.metadata, provenance: agent.provenance },
    delegation,
    ...(operator ? { operator } : {}),
  }

  // optional: a Session JWT is good for one request; the acceptance window bounds how long to remember it
  if (options.replay) {
    const key = await sha256hex(`${iss}\n${claims.jti}`)
    if (await options.replay(key, Math.ceil(iatWindow + 2 * tolerance))) {
      throw new PoppyReplayed('this Session JWT was already used', {
        claim: 'jti',
        reason: 'check_failed',
      })
    }
  }

  // §5.3 step 4 and §5.5
  if (options.sessions) {
    const state = await options.sessions(session, request)
    if (state) {
      if (state.ended)
        throw new PoppySessionEnded(
          'the Company ended this Session; start a new one with a new sid',
        )
      if (state.agentId !== undefined && state.agentId !== (claims.agent_id ?? null)) {
        throw new PoppyClaimValidationFailed(
          'agent_id differs from earlier requests in this Session',
          {
            claim: 'agent_id',
            reason: 'mismatch',
          },
        )
      }
    }
  }

  return { state: 'verified', session }
}

/**
 * Verifies a request's `Poppy-Session` header, and its `ath` binding to the access token, as Poppy
 * 1.0 §5.3 describes. Doesn't validate the access token itself: run your access token middleware
 * too.
 *
 * Returns `{ state: 'absent' }` when there is no `Poppy-Session` header, `verified` or `decoded`
 * when it passes, and `rejected` with a {@link errors.PoppyError} when a check fails. Throws
 * `TypeError` for invalid options, and rethrows errors from your callbacks.
 *
 * @param request The request.
 * @param options What to accept.
 */
export async function verifyPoppyRequest(
  request: Request,
  options: VerifyPoppyRequestOptions,
): Promise<PoppyResult> {
  validateVerifyOptions(options)
  const jwt = request.headers.get('poppy-session')
  if (jwt === null) return { state: 'absent' }
  try {
    return await verifySession(request, jwt, options)
  } catch (err) {
    if (err instanceof PoppyError) return { state: 'rejected', error: err }
    throw err
  }
}
