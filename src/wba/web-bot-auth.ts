/**
 * Web Bot Auth: verifying the HTTP Message Signature an operator (such as a Personal Agent's
 * operator) puts on its requests, with keys from the key directory its `Signature-Agent` header
 * names.
 *
 * Tracks draft-meunier-web-bot-auth-architecture and
 * draft-meunier-http-message-signatures-directory: `tag="web-bot-auth"`, `created`, `expires` and a
 * `keyid` that is the key's JWK thumbprint, with the directory at
 * `/.well-known/http-message-signatures-directory`. `Signature-Agent` may be a String (earlier
 * drafts) or a Dictionary whose member the signature names with `"signature-agent";key="…"`.
 *
 * @module
 */
import { type JWK, calculateJwkThumbprint } from 'jose'
import type { AgentResolver } from '../agent/resolver.js'
import type { AgentList } from '../agent/policy.js'
import { AgentMetadataError } from '../errors.js'
import { type Item, StructuredFieldError, parseDictionary, parseItem } from '../lib/sf.js'
import { epoch } from '../lib/util.js'
import {
  ComponentError,
  type ParsedSignature,
  algorithmFor,
  parseSignatureHeaders,
  signatureBase,
  usableForVerify,
  verifyWithJwk,
} from './httpsig.js'
import type {
  FailedOperatorSignature,
  HttpSigAlgorithm,
  OperatorFailure,
  OperatorSignature,
} from './types.js'

/** The well-known path of a key directory. */
export const DIRECTORY_PATH = '/.well-known/http-message-signatures-directory'

/** Options for Web Bot Auth verification. */
export interface WebBotAuthOptions {
  /**
   * Inside {@link verifyPoppyRequest}: when true, a request without a valid operator signature is
   * refused with `invalid_session`. Defaults to false: the result is only recorded, as the spec
   * says its absence doesn't make a Session JWT invalid (§5.3).
   */
  required?: boolean
  /** The `tag` a signature must have. Defaults to `web-bot-auth`. */
  tag?: string
  /** How old `created` may be, in seconds. Defaults to 300. */
  maxAge?: number
  /** Clock skew allowed on `created` and `expires`, in seconds. Defaults to 30. */
  clockTolerance?: number
  /** Whether `expires` is required. Defaults to true, as the draft requires it. */
  requireExpires?: boolean
  /** Components every signature must cover, besides `@authority` and `signature-agent`. */
  components?: readonly string[]
  /** Accepted algorithms. Defaults to `ed25519` and `ecdsa-p256-sha256`. */
  algorithms?: readonly HttpSigAlgorithm[]
  /**
   * Which key directories may be fetched: a list of directory URLs or `Signature-Agent` origins,
   * or a callback. Defaults to any URL that passes the URL guard.
   */
  directories?: AgentList | ((url: string) => boolean | Promise<boolean>)
  /**
   * Keys for signatures without `Signature-Agent`, such as an operator you configured by hand:
   * return the key for a `keyid`, or undefined.
   */
  keys?: (keyid: string) => JWK | undefined | Promise<JWK | undefined>
  /**
   * Replay check for `nonce`: return true when this nonce was already seen (a replay), otherwise
   * remember it for `ttlSeconds` and return false.
   */
  nonce?: (nonce: string, ttlSeconds: number) => Promise<boolean>
  /** Whether a `nonce` is required. Defaults to false. */
  requireNonce?: boolean
}

/** Options for {@link verifyWebBotAuth} on its own. */
export interface VerifyWebBotAuthOptions extends Omit<WebBotAuthOptions, 'required'> {
  /** Fetches and caches key directories. */
  agents: AgentResolver
  /** The URL the client used, when it differs from `request.url` (behind a proxy). */
  url?: URL
  /** Header fields to require coverage of when present, such as `poppy-session` and `authorization`. */
  coverWhenPresent?: readonly string[]
  currentDate?: Date
}

const RANK: Record<OperatorFailure, number> = {
  missing: 0,
  no_matching_tag: 1,
  malformed: 2,
  components: 3,
  algorithm: 4,
  directory: 5,
  key_not_found: 6,
  expired: 7,
  not_yet_valid: 7,
  replayed: 8,
  signature: 9,
}

function intParam(sig: ParsedSignature, name: string): number | undefined {
  const v = sig.params.get(name)
  return v?.type === 'integer' ? v.value : undefined
}

function strParam(sig: ParsedSignature, name: string): string | undefined {
  const v = sig.params.get(name)
  return v?.type === 'string' ? v.value : undefined
}

function nameOf(id: Item): string | undefined {
  return id.value.type === 'string' ? id.value.value : undefined
}

/** The directory URL from `Signature-Agent`, following the member the signature covers. */
function signatureAgentUrl(header: string, covered: Item): string {
  const key = covered.params.get('key')
  if (key !== undefined) {
    if (key.type !== 'string') throw new ComponentError('signature-agent;key must be a string')
    const member = parseDictionary(header).get(key.value)
    if (member?.kind !== 'item' || member.value.type !== 'string') {
      throw new ComponentError(`Signature-Agent has no string member ${key.value}`)
    }
    return member.value.value
  }
  const item = parseItem(header)
  if (item.value.type !== 'string') throw new ComponentError('Signature-Agent must be a String')
  return item.value.value
}

/** A `Signature-Agent` origin becomes its well-known directory; a URL with a path is used as is. */
export function directoryUrlOf(signatureAgent: string): string {
  const url = new URL(signatureAgent)
  if (url.pathname === '/' || url.pathname === '') return `${url.origin}${DIRECTORY_PATH}`
  return url.href
}

async function allowedDirectory(
  policy: WebBotAuthOptions['directories'],
  url: string,
  signatureAgent: string,
): Promise<boolean> {
  if (policy === undefined) return true
  if (typeof policy === 'function') return (await policy(url)) === true
  const list: readonly string[] = Array.isArray(policy)
    ? policy
    : [...(policy as ReadonlySet<string>)]
  let origin: string | undefined
  try {
    origin = new URL(signatureAgent).origin
  } catch {
    origin = undefined
  }
  return (
    list.includes(url) ||
    list.includes(signatureAgent) ||
    (origin !== undefined && list.includes(origin))
  )
}

/** @internal */
export function validateWebBotAuthOptions(o: unknown): void {
  if (o === undefined) return
  if (typeof o !== 'object' || o === null) throw new TypeError('"webBotAuth" must be an object')
  const w = o as WebBotAuthOptions
  for (const k of ['maxAge', 'clockTolerance'] as const) {
    if (w[k] !== undefined && (typeof w[k] !== 'number' || !(w[k]! >= 0))) {
      throw new TypeError(`"webBotAuth.${k}" must be a non-negative number of seconds`)
    }
  }
}

/**
 * Verifies a request's Web Bot Auth signature. Never throws for a bad signature: it returns
 * `{ verified: false, reason }`. Any one valid signature with the right `tag` is enough.
 *
 * @param request The request.
 * @param options Where keys come from and what a signature must cover.
 */
export async function verifyWebBotAuth(
  request: Request,
  options: VerifyWebBotAuthOptions,
): Promise<OperatorSignature> {
  const tag = options.tag ?? 'web-bot-auth'
  const tolerance = options.clockTolerance ?? 30
  const maxAge = options.maxAge ?? 300
  const algorithms = options.algorithms ?? ['ed25519', 'ecdsa-p256-sha256']
  const now = epoch(options.currentDate ?? new Date())
  const url = options.url ?? new URL(request.url)
  const message = { method: request.method, url, headers: request.headers }

  const inputHeader = request.headers.get('signature-input')
  const sigHeader = request.headers.get('signature')
  if (!inputHeader || !sigHeader) {
    return {
      verified: false,
      reason: 'missing',
      message: 'the request has no Signature-Input and Signature headers',
    }
  }
  let parsed: ParsedSignature[]
  try {
    parsed = parseSignatureHeaders(inputHeader, sigHeader)
  } catch (err) {
    if (!(err instanceof StructuredFieldError)) throw err
    return {
      verified: false,
      reason: 'malformed',
      message: `Signature-Input or Signature doesn't parse: ${err.message}`,
    }
  }
  const candidates = parsed.filter((s) => strParam(s, 'tag') === tag)
  if (candidates.length === 0) {
    return { verified: false, reason: 'no_matching_tag', message: `no signature has tag="${tag}"` }
  }

  let best: FailedOperatorSignature = {
    verified: false,
    reason: 'missing',
    message: 'no signature could be used',
  }
  const note = (reason: OperatorFailure, msg: string) => {
    if (RANK[reason] >= RANK[best.reason]) best = { verified: false, reason, message: msg }
  }
  const signatureAgentHeader = request.headers.get('signature-agent')

  for (const sig of candidates) {
    if (!sig.signature) {
      note('malformed', `Signature has no byte sequence for ${sig.label}`)
      continue
    }
    const created = intParam(sig, 'created')
    const expires = intParam(sig, 'expires')
    const keyid = strParam(sig, 'keyid')
    const nonce = strParam(sig, 'nonce')
    const algParam = strParam(sig, 'alg')
    if (
      created === undefined ||
      keyid === undefined ||
      (options.requireExpires !== false && expires === undefined)
    ) {
      note('malformed', `signature ${sig.label} needs created, expires and keyid`)
      continue
    }
    if (options.requireNonce && nonce === undefined) {
      note('malformed', `signature ${sig.label} needs a nonce`)
      continue
    }
    if (created > now + tolerance) {
      note('not_yet_valid', `signature ${sig.label} was created in the future`)
      continue
    }
    if (
      now - created > maxAge + tolerance ||
      (expires !== undefined && expires <= now - tolerance)
    ) {
      note('expired', `signature ${sig.label} has expired`)
      continue
    }

    const names = sig.components.map(nameOf)
    const need = ['@authority', ...(options.components ?? [])]
    if (signatureAgentHeader !== null) need.push('signature-agent')
    for (const h of options.coverWhenPresent ?? []) if (request.headers.has(h)) need.push(h)
    const missing = need.filter((n) => !names.includes(n))
    if (missing.length) {
      note('components', `signature ${sig.label} doesn't cover ${missing.join(', ')}`)
      continue
    }

    // where the key comes from
    let jwk: JWK | undefined
    let signatureAgent: string | undefined
    let directory: string | undefined
    const match = async (k: JWK) =>
      usableForVerify(k) &&
      (k.kid === keyid || (await calculateJwkThumbprint(k).catch(() => '')) === keyid)
    if (signatureAgentHeader !== null) {
      const covered = sig.components.find((c) => nameOf(c) === 'signature-agent')!
      try {
        signatureAgent = signatureAgentUrl(signatureAgentHeader, covered)
        directory = directoryUrlOf(signatureAgent)
      } catch (err) {
        note(
          'malformed',
          `Signature-Agent can't be used: ${err instanceof Error ? err.message : String(err)}`,
        )
        continue
      }
      if (!(await allowedDirectory(options.directories, directory, signatureAgent))) {
        note('directory', `the key directory ${directory} isn't allowed`)
        continue
      }
      try {
        ;({ jwk } = await options.agents.directoryKey(directory, match))
      } catch (err) {
        if (!(err instanceof AgentMetadataError)) throw err
        note(err.reason === 'missing' ? 'key_not_found' : 'directory', err.message)
        continue
      }
    } else if (options.keys) {
      jwk = await options.keys(keyid)
      if (!jwk) {
        note('key_not_found', `no configured key for keyid "${keyid}"`)
        continue
      }
    } else {
      note('key_not_found', 'the request has no Signature-Agent and no keys are configured')
      continue
    }

    const alg = algorithmFor(jwk, algParam)
    if (!alg || !algorithms.includes(alg)) {
      note('algorithm', `algorithm ${algParam ?? alg ?? jwk.kty} isn't accepted`)
      continue
    }
    let base: string
    try {
      base = signatureBase(sig, message)
    } catch (err) {
      if (!(err instanceof ComponentError || err instanceof StructuredFieldError)) throw err
      note('components', err.message)
      continue
    }
    let ok = false
    try {
      ok = await verifyWithJwk(base, sig.signature, jwk, alg)
    } catch {
      ok = false
    }
    if (!ok) {
      note('signature', `signature ${sig.label} doesn't verify`)
      continue
    }
    if (
      nonce !== undefined &&
      options.nonce &&
      (await options.nonce(nonce, maxAge + 2 * tolerance))
    ) {
      note('replayed', `signature ${sig.label} reuses a nonce`)
      continue
    }
    return {
      verified: true,
      label: sig.label,
      keyid,
      alg,
      created,
      tag,
      components: sig.components.map((c) => nameOf(c) ?? ''),
      ...(expires !== undefined ? { expires } : {}),
      ...(nonce !== undefined ? { nonce } : {}),
      ...(signatureAgent !== undefined ? { signatureAgent } : {}),
      ...(directory !== undefined ? { directory } : {}),
    }
  }
  return best
}
