/**
 * Web Bot Auth result types.
 *
 * @module
 */

/** HTTP Message Signature algorithms (RFC 9421 §3.3) this library verifies. */
export type HttpSigAlgorithm =
  | 'ed25519'
  | 'ecdsa-p256-sha256'
  | 'ecdsa-p384-sha384'
  | 'rsa-pss-sha512'
  | 'rsa-v1_5-sha256'

/** Why no operator signature verified. */
export type OperatorFailure =
  | 'missing'
  | 'malformed'
  | 'no_matching_tag'
  | 'components'
  | 'expired'
  | 'not_yet_valid'
  | 'directory'
  | 'key_not_found'
  | 'algorithm'
  | 'signature'
  | 'replayed'

/** A verified Web Bot Auth signature: which operator key signed the request. */
export interface VerifiedOperatorSignature {
  verified: true
  /** The signature's label in `Signature-Input`, such as `sig1`. */
  label: string
  /** The `keyid` parameter: the JWK thumbprint of the operator key. */
  keyid: string
  alg: HttpSigAlgorithm
  created: number
  expires?: number
  nonce?: string
  tag: string
  /** The `Signature-Agent` URL the key directory was fetched from. */
  signatureAgent?: string
  /** The key directory the key came from. */
  directory?: string
  /** The covered components, as they appear in the signature base. */
  components: string[]
}

/** No operator signature verified. */
export interface FailedOperatorSignature {
  verified: false
  reason: OperatorFailure
  message: string
}

/**
 * The outcome of checking a request's Web Bot Auth signature. It authenticates the operator's key
 * source, not a `client_id` (Poppy 1.0 §5.3): use it as a signal for policy, never instead of the
 * Session JWT.
 */
export type OperatorSignature = VerifiedOperatorSignature | FailedOperatorSignature
