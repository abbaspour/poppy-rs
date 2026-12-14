/**
 * `Poppy-Version` and `Poppy-Extensions` (Poppy 1.0 §3.4).
 *
 * @module
 */
import { type BareItem, StructuredFieldError, parseList } from './lib/sf.js'

/** A `major.minor` protocol version. */
export interface PoppyVersion {
  major: number
  minor: number
  /** As sent, trimmed, such as `1.0`. */
  raw: string
}

/** The parameters an extension was declared with, such as `v` in `"operations";v="3"`. */
export interface ExtensionDeclaration {
  /** The extension version from the `v` parameter, when it is an integer or a numeric string. */
  v?: number
  /** Every parameter, as sent. */
  params: Record<string, string | number | boolean>
}

/** Parses a `Poppy-Version` value such as `1.0`, or returns `undefined` when it isn't `major.minor`. */
export function parsePoppyVersion(value: string | null | undefined): PoppyVersion | undefined {
  if (typeof value !== 'string') return undefined
  const raw = value.trim()
  const m = /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/.exec(raw)
  if (!m) return undefined
  return { major: Number(m[1]), minor: Number(m[2]), raw }
}

/**
 * Two versions are compatible when they have the same major version and, before 1.0, the same
 * minor version (§3.4).
 */
export function isCompatibleVersion(a: PoppyVersion, b: PoppyVersion): boolean {
  if (a.major !== b.major) return false
  return a.major !== 0 || a.minor === b.minor
}

function paramValue(v: BareItem): string | number | boolean {
  switch (v.type) {
    case 'integer':
    case 'decimal':
    case 'date':
      return v.value
    case 'boolean':
      return v.value
    case 'binary':
      return Array.from(v.value, (b) => b.toString(16).padStart(2, '0')).join('')
    default:
      return v.value
  }
}

/**
 * Parses `Poppy-Extensions`, an RFC 9651 List of Strings with parameters. A missing value, or one
 * that fails to parse, declares no extensions (§3.4). Members that aren't strings are ignored.
 */
export function parsePoppyExtensions(
  value: string | null | undefined,
): ReadonlyMap<string, ExtensionDeclaration> {
  const out = new Map<string, ExtensionDeclaration>()
  if (typeof value !== 'string' || value.trim() === '') return out
  let members
  try {
    members = parseList(value)
  } catch (err) {
    if (err instanceof StructuredFieldError) return out
    throw err
  }
  for (const m of members) {
    if (m.kind !== 'item' || m.value.type !== 'string') continue
    const params: Record<string, string | number | boolean> = {}
    for (const [k, v] of m.params) params[k] = paramValue(v)
    const decl: ExtensionDeclaration = { params }
    const v = m.params.get('v')
    if (v?.type === 'integer') decl.v = v.value
    else if (v?.type === 'string' && /^\d{1,6}$/.test(v.value)) decl.v = Number(v.value)
    out.set(m.value.value, decl)
  }
  return out
}
