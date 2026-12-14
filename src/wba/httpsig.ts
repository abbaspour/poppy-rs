/**
 * HTTP Message Signatures (RFC 9421), verification side: parsing `Signature-Input` and `Signature`,
 * deriving component values, building the signature base and verifying it with a JWK.
 *
 * Supported components: `@method`, `@target-uri`, `@authority`, `@scheme`, `@request-target`,
 * `@path`, `@query`, `@query-param;name=…`, and header fields, plain or with `;key=…` (a member of a
 * Dictionary field). `;sf`, `;bs`, `;req` and `;tr` aren't supported; a signature that uses them
 * can't be verified.
 *
 * @module
 */
import type { JWK } from 'jose'
import {
  type InnerList,
  type Item,
  type Parameters,
  StructuredFieldError,
  parseDictionary,
  serializeInnerList,
  serializeItem,
  serializeMember,
} from '../lib/sf.js'
import type { HttpSigAlgorithm } from './types.js'

/** The parts of a request a signature covers. `url` is the URL the client used. */
export interface SignedMessage {
  method: string
  url: URL
  headers: Headers
}

/** One signature from `Signature-Input` and `Signature`. */
export interface ParsedSignature {
  label: string
  /** Component identifiers, such as `"@authority"` or `"signature-agent";key="agent1"`. */
  components: Item[]
  params: Parameters
  /** The inner list as parsed, for the `@signature-params` line. */
  input: InnerList
  /** Undefined when `Signature` has no member with this label. */
  signature: Uint8Array | undefined
}

/** A component can't be derived for this message. */
export class ComponentError extends Error {
  override name = 'ComponentError'
}

/**
 * Parses `Signature-Input` and `Signature`. Throws {@link StructuredFieldError} when either doesn't
 * parse.
 */
export function parseSignatureHeaders(
  signatureInput: string,
  signature: string,
): ParsedSignature[] {
  const inputs = parseDictionary(signatureInput)
  const sigs = parseDictionary(signature)
  const out: ParsedSignature[] = []
  for (const [label, member] of inputs) {
    if (member.kind !== 'inner')
      throw new StructuredFieldError(`Signature-Input member ${label} isn't an inner list`)
    const sig = sigs.get(label)
    out.push({
      label,
      components: member.items,
      params: member.params,
      input: member,
      signature: sig?.kind === 'item' && sig.value.type === 'binary' ? sig.value.value : undefined,
    })
  }
  return out
}

function componentName(id: Item): string {
  if (id.value.type !== 'string')
    throw new ComponentError('a component identifier must be a string')
  return id.value.value
}

function queryParam(url: URL, name: string): string {
  const values = new URLSearchParams(url.search).getAll(name)
  if (values.length !== 1) throw new ComponentError(`@query-param ${name} must appear exactly once`)
  const encoded = new URLSearchParams([['x', values[0]!]]).toString().slice(2)
  return encoded
}

/** Derives one component's value (RFC 9421 §2). Throws {@link ComponentError}. */
export function componentValue(id: Item, message: SignedMessage): string {
  const name = componentName(id)
  const params = new Set(id.params.keys())
  const allow = (...ok: string[]) => {
    for (const p of params)
      if (!ok.includes(p)) throw new ComponentError(`${name};${p} is not supported`)
  }
  const { url } = message
  switch (name) {
    case '@method':
      allow()
      return message.method
    case '@target-uri':
      allow()
      return url.href.replace(/#.*$/, '')
    case '@authority':
      allow()
      return url.host.toLowerCase()
    case '@scheme':
      allow()
      return url.protocol.slice(0, -1).toLowerCase()
    case '@request-target':
      allow()
      return `${url.pathname || '/'}${url.search}`
    case '@path':
      allow()
      return url.pathname || '/'
    case '@query':
      allow()
      return url.search || '?'
    case '@query-param': {
      allow('name')
      const n = id.params.get('name')
      if (n?.type !== 'string') throw new ComponentError('@query-param needs a name parameter')
      return queryParam(url, n.value)
    }
    case '@signature-params':
      throw new ComponentError('@signature-params must not be listed as a covered component')
    default: {
      if (name.startsWith('@'))
        throw new ComponentError(`derived component ${name} is not supported`)
      if (name !== name.toLowerCase())
        throw new ComponentError('header field names must be lowercase')
      allow('key')
      const raw = message.headers.get(name)
      if (raw === null) throw new ComponentError(`the request has no ${name} header`)
      const key = id.params.get('key')
      if (key === undefined) return raw.trim().replace(/\s*\r?\n\s*/g, ' ')
      if (key.type !== 'string') throw new ComponentError(`${name};key must be a string`)
      let dict
      try {
        dict = parseDictionary(raw)
      } catch {
        throw new ComponentError(`${name} isn't a Dictionary`)
      }
      const member = dict.get(key.value)
      if (!member) throw new ComponentError(`${name} has no member ${key.value}`)
      return serializeMember(member)
    }
  }
}

/** Builds the signature base (RFC 9421 §2.5). Throws {@link ComponentError}. */
export function signatureBase(
  sig: Pick<ParsedSignature, 'components' | 'input'>,
  message: SignedMessage,
): string {
  const seen = new Set<string>()
  const lines: string[] = []
  for (const id of sig.components) {
    const serialized = serializeItem(id)
    if (seen.has(serialized)) throw new ComponentError(`component ${serialized} is listed twice`)
    seen.add(serialized)
    lines.push(`${serialized}: ${componentValue(id, message)}`)
  }
  lines.push(`"@signature-params": ${serializeInnerList(sig.input)}`)
  return lines.join('\n')
}

// Plain object types rather than the DOM's WebCrypto parameter types, so this compiles against both
// the DOM lib and @cloudflare/workers-types.
interface AlgorithmUse {
  import: { name: string; namedCurve?: string; hash?: string }
  verify: { name: string; hash?: string; saltLength?: number }
  kty: string
  crv?: string
  length?: number
}

const ALGORITHMS: Record<HttpSigAlgorithm, AlgorithmUse> = {
  ed25519: {
    import: { name: 'Ed25519' },
    verify: { name: 'Ed25519' },
    kty: 'OKP',
    crv: 'Ed25519',
    length: 64,
  },
  'ecdsa-p256-sha256': {
    import: { name: 'ECDSA', namedCurve: 'P-256' },
    verify: { name: 'ECDSA', hash: 'SHA-256' },
    kty: 'EC',
    crv: 'P-256',
    length: 64,
  },
  'ecdsa-p384-sha384': {
    import: { name: 'ECDSA', namedCurve: 'P-384' },
    verify: { name: 'ECDSA', hash: 'SHA-384' },
    kty: 'EC',
    crv: 'P-384',
    length: 96,
  },
  'rsa-pss-sha512': {
    import: { name: 'RSA-PSS', hash: 'SHA-512' },
    verify: { name: 'RSA-PSS', saltLength: 64 },
    kty: 'RSA',
  },
  'rsa-v1_5-sha256': {
    import: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    verify: { name: 'RSASSA-PKCS1-v1_5' },
    kty: 'RSA',
  },
}

/**
 * The algorithm for a key: the `alg` parameter when the signature has one (it must suit the key),
 * otherwise what the key implies. RSA keys need `alg` on the signature or a JWK `alg` of `PS512` or
 * `RS256`.
 */
export function algorithmFor(jwk: JWK, alg: string | undefined): HttpSigAlgorithm | undefined {
  if (alg !== undefined) {
    const use = ALGORITHMS[alg as HttpSigAlgorithm]
    if (!use || use.kty !== jwk.kty || (use.crv !== undefined && use.crv !== jwk.crv))
      return undefined
    return alg as HttpSigAlgorithm
  }
  if (jwk.kty === 'OKP' && jwk.crv === 'Ed25519') return 'ed25519'
  if (jwk.kty === 'EC' && jwk.crv === 'P-256') return 'ecdsa-p256-sha256'
  if (jwk.kty === 'EC' && jwk.crv === 'P-384') return 'ecdsa-p384-sha384'
  if (jwk.kty === 'RSA' && jwk.alg === 'PS512') return 'rsa-pss-sha512'
  if (jwk.kty === 'RSA' && jwk.alg === 'RS256') return 'rsa-v1_5-sha256'
  return undefined
}

/** Keys meant for something other than verifying signatures aren't candidates. */
export function usableForVerify(jwk: JWK): boolean {
  if (jwk.use !== undefined && jwk.use !== 'sig') return false
  if (jwk.key_ops !== undefined && !jwk.key_ops.includes('verify')) return false
  return true
}

/** Verifies `signature` over `base` with a public JWK. Returns false for a bad signature. */
export async function verifyWithJwk(
  base: string,
  signature: Uint8Array,
  jwk: JWK,
  alg: HttpSigAlgorithm,
): Promise<boolean> {
  const use = ALGORITHMS[alg]
  if (use.length !== undefined && signature.byteLength !== use.length) return false
  if (jwk.kty !== use.kty) return false
  const material: JsonWebKey = { kty: use.kty }
  for (const k of ['crv', 'x', 'y', 'n', 'e'] as const)
    if (jwk[k] !== undefined) material[k] = jwk[k] as string
  const key = await crypto.subtle.importKey('jwk', material, use.import, false, ['verify'])
  return crypto.subtle.verify(
    use.verify,
    key,
    signature as Uint8Array<ArrayBuffer>,
    new TextEncoder().encode(base),
  )
}
