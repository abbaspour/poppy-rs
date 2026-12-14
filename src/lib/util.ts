/**
 * Small shared helpers.
 *
 * @internal
 * @module
 */
import { base64url } from 'jose'

const encoder = new TextEncoder()

export async function sha256(value: string | Uint8Array): Promise<Uint8Array> {
  const data = typeof value === 'string' ? encoder.encode(value) : value
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data as Uint8Array<ArrayBuffer>))
}

/** base64url(SHA-256(value)), no padding: the `ath` encoding (RFC 9449 §4.2). */
export async function sha256b64url(value: string): Promise<string> {
  return base64url.encode(await sha256(value))
}

export async function sha256hex(value: string): Promise<string> {
  let out = ''
  for (const b of await sha256(value)) out += b.toString(16).padStart(2, '0')
  return out
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** Seconds since the epoch. */
export function epoch(date: Date): number {
  return Math.floor(date.getTime() / 1000)
}

/** Parses a JSON object from bytes, or returns undefined. */
export function parseJsonObject(bytes: Uint8Array): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(
      new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes),
    )
    return isObject(value) ? value : undefined
  } catch {
    return undefined
  }
}

/** Decodes the payload of a compact JWS without verifying it, or returns undefined. */
export function unverifiedPayload(jws: string): Record<string, unknown> | undefined {
  const parts = jws.split('.')
  if (parts.length !== 3 || !parts[1]) return undefined
  try {
    return parseJsonObject(base64url.decode(parts[1]))
  } catch {
    return undefined
  }
}

/** Decodes the protected header of a compact JWS without verifying it, or returns undefined. */
export function unverifiedHeader(jws: string): Record<string, unknown> | undefined {
  const parts = jws.split('.')
  if (parts.length !== 3 || !parts[0]) return undefined
  try {
    return parseJsonObject(base64url.decode(parts[0]))
  } catch {
    return undefined
  }
}

/** A bounded map that forgets the least recently used entry. */
export class Lru<K, V> {
  readonly max: number
  readonly #map = new Map<K, V>()

  constructor(max: number) {
    this.max = max
  }

  get(key: K): V | undefined {
    const v = this.#map.get(key)
    if (v !== undefined) {
      this.#map.delete(key)
      this.#map.set(key, v)
    }
    return v
  }

  set(key: K, value: V): void {
    this.#map.delete(key)
    this.#map.set(key, value)
    while (this.#map.size > this.max) {
      const oldest = this.#map.keys().next()
      if (oldest.done) break
      this.#map.delete(oldest.value)
    }
  }

  delete(key: K): void {
    this.#map.delete(key)
  }

  clear(): void {
    this.#map.clear()
  }
}

/**
 * True on runtimes where a promise created while handling one request must not be awaited while
 * handling another (Cloudflare Workers, Vercel Edge). Same detection as jose's `createRemoteJWKSet`.
 */
export function isolatesRequests(): boolean {
  const g = globalThis as {
    WebSocketPair?: unknown
    EdgeRuntime?: unknown
    navigator?: { userAgent?: string }
  }
  return (
    typeof g.WebSocketPair !== 'undefined' ||
    g.navigator?.userAgent === 'Cloudflare-Workers' ||
    g.EdgeRuntime === 'vercel'
  )
}

export function validateSeconds(name: string, value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new TypeError(`"${name}" must be a non-negative number of seconds`)
  }
  return value
}

export function validateMillis(name: string, value: unknown): number {
  if (typeof value !== 'number' || Number.isNaN(value) || value < 0) {
    throw new TypeError(`"${name}" must be a non-negative number of milliseconds`)
  }
  return value
}
