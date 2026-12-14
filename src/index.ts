/**
 * Resource-server middleware for the Poppy Personal Agent Protocol 1.0.
 *
 * Verifies the `Poppy-Session` header and the delegation it carries, binds it to the access token
 * (`ath`, and the token's `client_id`), applies an agent allow/block policy, and optionally
 * verifies the operator's Web Bot Auth signature. It runs on Cloudflare Workers, Node, Deno and
 * Bun, using only Web APIs.
 *
 * - {@link verify.verifyPoppyRequest}: framework-free verification.
 * - {@link agent/resolver.createAgentResolver}: fetches and caches agents' metadata and keys.
 * - `@abbaspour/poppy-rs/hono`: Hono middleware and route guards.
 * - `@abbaspour/poppy-rs/cloudflare`: Workers KV adapters.
 * - `@abbaspour/poppy-rs/wba`: Web Bot Auth on its own.
 * - `@abbaspour/poppy-rs/testing`: a fake Personal Agent for tests.
 *
 * @module
 */
import * as errors from './errors.js'

export { errors }
export { errorResponse, PoppyError } from './errors.js'
export type { PoppyErrorCode, PoppyFailureReason, PoppyWireError } from './errors.js'

export { accessTokenOf, publicUrlOf, validateVerifyOptions, verifyPoppyRequest } from './verify.js'
export type {
  AccessTokenOptions,
  DecodedPoppySession,
  PoppyResult,
  PoppySession,
  ReplayCheck,
  SessionLookup,
  SessionRecordState,
  VerifiedPoppySession,
  VerifyPoppyRequestOptions,
} from './verify.js'

export { decodePoppySession, ID_PATTERN } from './decode.js'
export type { DecodedSessionJwt, SessionClaims, SessionHeader } from './decode.js'
export type { DelegationInfo } from './delegation.js'

export { agentCache, createAgentResolver, customFetch } from './agent/resolver.js'
export type {
  AgentCacheEntry,
  AgentCacheStore,
  AgentResolver,
  AgentResolverOptions,
  CacheMaxAge,
  ClientMetadata,
  FetchImplementation,
  Provenance,
  ResolvedAgent,
  ResolvedDirectory,
} from './agent/resolver.js'

export { byDomainSuffix, byOrigin } from './agent/policy.js'
export type {
  AgentList,
  AgentPolicy,
  AllowCallback,
  BlockCallback,
  VerifiedAgent,
} from './agent/policy.js'

export { assertFetchableUrl, isSameDomain } from './agent/url-guard.js'
export type { UrlGuardOptions } from './agent/url-guard.js'

export { isCompatibleVersion, parsePoppyExtensions, parsePoppyVersion } from './version.js'
export type { ExtensionDeclaration, PoppyVersion } from './version.js'

export type { WebBotAuthOptions } from './wba/web-bot-auth.js'
export type { OperatorSignature } from './wba/types.js'
