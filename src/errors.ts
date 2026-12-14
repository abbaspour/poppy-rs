/**
 * Errors, modelled on jose's: every class has a stable `code`, plus the Poppy wire `error` and HTTP
 * `status` to answer with (Poppy 1.0 §5.3, §7). Session errors are HTTP 400 with a JSON body, never
 * `WWW-Authenticate`, so that OAuth libraries don't discard a valid access token.
 *
 * @example
 *
 * ```ts
 * import { errors } from '@abbaspour/poppy-rs'
 *
 * if (result.state === 'rejected' && result.error instanceof errors.PoppyAgentRefused) {
 *   // …
 * }
 * ```
 *
 * @module
 */

/** The `error` values a resource answers with for a failed Session check (Poppy 1.0 §7). */
export type PoppyWireError = 'invalid_session' | 'session_ended' | 'version_unsupported'

/** Why a check failed, in the style of jose's `JWTClaimValidationFailed.reason`. */
export type PoppyFailureReason =
  | 'missing'
  | 'invalid'
  | 'check_failed'
  | 'mismatch'
  | 'unexpected'
  | 'expired'
  | 'unspecified'
  | (string & {})

/** Every error code this library uses. */
export type PoppyErrorCode =
  | 'ERR_POPPY_GENERIC'
  | 'ERR_POPPY_VERSION_UNSUPPORTED'
  | 'ERR_POPPY_SESSION_MISSING'
  | 'ERR_POPPY_SESSION_INVALID'
  | 'ERR_POPPY_CLAIM_VALIDATION_FAILED'
  | 'ERR_POPPY_DELEGATION_INVALID'
  | 'ERR_POPPY_ACCESS_TOKEN_BINDING_FAILED'
  | 'ERR_POPPY_AGENT_METADATA'
  | 'ERR_POPPY_AGENT_REFUSED'
  | 'ERR_POPPY_REPLAYED'
  | 'ERR_POPPY_SESSION_ENDED'
  | 'ERR_POPPY_OPERATOR_SIGNATURE_INVALID'

/** Base class. Its subclasses say which check failed. */
export class PoppyError extends Error {
  /** @ignore */
  static code: PoppyErrorCode = 'ERR_POPPY_GENERIC'

  /** A stable code for this kind of failure, such as `ERR_POPPY_DELEGATION_INVALID`. */
  code: PoppyErrorCode | (string & {}) = 'ERR_POPPY_GENERIC'

  /** The Poppy `error` to send. */
  error: PoppyWireError = 'invalid_session'

  /** The HTTP status to send. */
  status: number = 400

  /** Which check failed, for logs. */
  reason: PoppyFailureReason = 'unspecified'

  /** The claim or header member the check was about, when there is one. */
  claim?: string

  constructor(
    message?: string,
    options?: { cause?: unknown; reason?: PoppyFailureReason; claim?: string },
  ) {
    super(message, options?.cause === undefined ? undefined : { cause: options.cause })
    this.name = this.constructor.name
    if (options?.reason) this.reason = options.reason
    if (options?.claim) this.claim = options.claim
    ;(Error as { captureStackTrace?: (t: object, c: unknown) => void }).captureStackTrace?.(
      this,
      this.constructor,
    )
  }
}

/** `Poppy-Version` is missing, malformed, or not compatible with a version this resource serves (§3.4). */
export class PoppyVersionUnsupported extends PoppyError {
  /** @ignore */
  static override code: PoppyErrorCode = 'ERR_POPPY_VERSION_UNSUPPORTED'
  override code: PoppyErrorCode | (string & {}) = 'ERR_POPPY_VERSION_UNSUPPORTED'
  override error: PoppyWireError = 'version_unsupported'
}

/** The request has no `Poppy-Session` header, and the endpoint needs one. */
export class PoppySessionMissing extends PoppyError {
  /** @ignore */
  static override code: PoppyErrorCode = 'ERR_POPPY_SESSION_MISSING'
  override code: PoppyErrorCode | (string & {}) = 'ERR_POPPY_SESSION_MISSING'
}

/** The Session JWT is malformed, has the wrong JOSE header, or its signature doesn't verify. */
export class PoppySessionInvalid extends PoppyError {
  /** @ignore */
  static override code: PoppyErrorCode = 'ERR_POPPY_SESSION_INVALID'
  override code: PoppyErrorCode | (string & {}) = 'ERR_POPPY_SESSION_INVALID'
}

/** A Session JWT claim is missing, has the wrong type, or doesn't match the request. */
export class PoppyClaimValidationFailed extends PoppyError {
  /** @ignore */
  static override code: PoppyErrorCode = 'ERR_POPPY_CLAIM_VALIDATION_FAILED'
  override code: PoppyErrorCode | (string & {}) = 'ERR_POPPY_CLAIM_VALIDATION_FAILED'
}

/** The delegation in `poppy_dlg` is missing or fails a check (§5.2, "Delegated keys"). */
export class PoppyDelegationInvalid extends PoppyError {
  /** @ignore */
  static override code: PoppyErrorCode = 'ERR_POPPY_DELEGATION_INVALID'
  override code: PoppyErrorCode | (string & {}) = 'ERR_POPPY_DELEGATION_INVALID'
}

/**
 * The Session JWT isn't bound to the request's access token: `ath` doesn't match, is missing, or is
 * present without a token; or the token was issued to a different `client_id` than `iss` (§5.3
 * step 3).
 */
export class PoppyAccessTokenBindingFailed extends PoppyError {
  /** @ignore */
  static override code: PoppyErrorCode = 'ERR_POPPY_ACCESS_TOKEN_BINDING_FAILED'
  override code: PoppyErrorCode | (string & {}) = 'ERR_POPPY_ACCESS_TOKEN_BINDING_FAILED'
}

/**
 * The agent's client metadata or key set couldn't be fetched or was refused. `transient` is true
 * when the agent's server failed (network, timeout, 5xx, 429) rather than answering with something
 * this library refuses; an application may want to answer 503 for those (see `onError`).
 */
export class AgentMetadataError extends PoppyError {
  /** @ignore */
  static override code: PoppyErrorCode = 'ERR_POPPY_AGENT_METADATA'
  override code: PoppyErrorCode | (string & {}) = 'ERR_POPPY_AGENT_METADATA'
  transient: boolean

  constructor(
    message: string,
    options?: { cause?: unknown; transient?: boolean; reason?: PoppyFailureReason },
  ) {
    super(message, options)
    this.transient = options?.transient ?? false
  }
}

/** The agent policy (block or allow list) refused this Personal Agent (§4.1). */
export class PoppyAgentRefused extends PoppyError {
  /** @ignore */
  static override code: PoppyErrorCode = 'ERR_POPPY_AGENT_REFUSED'
  override code: PoppyErrorCode | (string & {}) = 'ERR_POPPY_AGENT_REFUSED'
}

/** The Session JWT's `jti` was already used (§5.3, optional replay check). */
export class PoppyReplayed extends PoppyError {
  /** @ignore */
  static override code: PoppyErrorCode = 'ERR_POPPY_REPLAYED'
  override code: PoppyErrorCode | (string & {}) = 'ERR_POPPY_REPLAYED'
}

/** The Company ended this Session (§5.5). */
export class PoppySessionEnded extends PoppyError {
  /** @ignore */
  static override code: PoppyErrorCode = 'ERR_POPPY_SESSION_ENDED'
  override code: PoppyErrorCode | (string & {}) = 'ERR_POPPY_SESSION_ENDED'
  override error: PoppyWireError = 'session_ended'
}

/** A required Web Bot Auth operator signature is missing or doesn't verify. */
export class PoppyOperatorSignatureInvalid extends PoppyError {
  /** @ignore */
  static override code: PoppyErrorCode = 'ERR_POPPY_OPERATOR_SIGNATURE_INVALID'
  override code: PoppyErrorCode | (string & {}) = 'ERR_POPPY_OPERATOR_SIGNATURE_INVALID'
}

/**
 * The response Poppy 1.0 §5.3 and §7 specify for an error: its `status`, a JSON body with `error`
 * and `error_description`, and `cache-control: no-store`.
 *
 * @param error The error.
 * @param options.description Set to `false` to leave `error_description` out, or to a string to
 *   replace the error's message.
 */
export function errorResponse(
  error: PoppyError,
  options?: { description?: string | false },
): Response {
  const description =
    options?.description === false ? undefined : (options?.description ?? error.message)
  const body = description
    ? { error: error.error, error_description: description }
    : { error: error.error }
  return new Response(JSON.stringify(body), {
    status: error.status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  })
}
