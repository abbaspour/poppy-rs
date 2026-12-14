/**
 * Web Bot Auth and HTTP Message Signatures (RFC 9421), usable on their own, for example to tell a
 * verified web agent from an unverified one on routes that don't use Poppy.
 *
 * @example
 *
 * ```ts
 * import { createAgentResolver } from '@abbaspour/poppy-rs'
 * import { verifyWebBotAuth } from '@abbaspour/poppy-rs/wba'
 *
 * const agents = createAgentResolver()
 * const operator = await verifyWebBotAuth(request, { agents })
 * if (operator.verified) console.log('signed by', operator.signatureAgent)
 * ```
 *
 * @module
 */
export {
  DIRECTORY_PATH,
  directoryUrlOf,
  verifyWebBotAuth,
  type VerifyWebBotAuthOptions,
  type WebBotAuthOptions,
} from './web-bot-auth.js'
export {
  ComponentError,
  algorithmFor,
  componentValue,
  parseSignatureHeaders,
  signatureBase,
  verifyWithJwk,
  type ParsedSignature,
  type SignedMessage,
} from './httpsig.js'
export type {
  FailedOperatorSignature,
  HttpSigAlgorithm,
  OperatorFailure,
  OperatorSignature,
  VerifiedOperatorSignature,
} from './types.js'
