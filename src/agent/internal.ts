/**
 * State a resolver shares with the verifier but doesn't expose.
 *
 * @internal
 * @module
 */
import type { JWK } from 'jose'
import { Lru } from '../lib/util.js'

/** A delegation that verified, kept by the SHA-256 of its compact form (guides, "Caching"). */
export interface CachedDelegation {
  iss: string
  kid: string
  /** The public members of the key that signed it, so a reused kid with new key material misses. */
  signer: string
  alg: 'ES256' | 'PS384'
  iat: number
  exp: number
  jti?: string
  cnf: JWK
  jkt: string
}

export interface ResolverInternals {
  delegations: Lru<string, CachedDelegation>
}

export const internals: WeakMap<object, ResolverInternals> = new WeakMap()
