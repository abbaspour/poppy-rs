/**
 * Fetches and caches what a resource needs to know about a Personal Agent: its client metadata
 * document (the `client_id` URL, §4.1) and the key set at its `jwks_uri`. It also fetches Web Bot
 * Auth key directories. The design follows jose's `createRemoteJWKSet`: one long-lived resolver per
 * process or isolate, cache bounds in milliseconds, a cooldown between refetches, and symbol keys
 * for the advanced hooks.
 *
 * @example
 *
 * ```ts
 * import { createAgentResolver } from '@abbaspour/poppy-rs'
 *
 * // module scope, so every request shares the cache
 * const agents = createAgentResolver()
 * ```
 *
 * @example
 *
 * Sharing copies between Cloudflare Workers isolates through KV
 *
 * ```ts
 * import { env } from 'cloudflare:workers'
 * import { agentCache, createAgentResolver } from '@abbaspour/poppy-rs'
 * import { kvAgentCache } from '@abbaspour/poppy-rs/cloudflare'
 *
 * const agents = createAgentResolver({ [agentCache]: kvAgentCache(env.CACHE) })
 * ```
 *
 * @module
 */
import type { JWK } from 'jose'
import { AgentMetadataError } from '../errors.js'
import { Lru, isObject, isolatesRequests, sha256hex, validateMillis } from '../lib/util.js'
import { internals } from './internal.js'
import { assertFetchableUrl, isSameDomain } from './url-guard.js'

/**
 * Use a custom fetch, for example to route requests through a proxy, check the resolved address,
 * or to serve a test agent's documents. It is called with redirects turned off and a timeout
 * signal.
 */
export const customFetch: unique symbol = Symbol('@abbaspour/poppy-rs/customFetch')

/**
 * A shared store for fetched documents, such as Workers KV, Redis or a database, so that one
 * instance's fetch serves the others, and so that an outage at the agent can fall back on a recent
 * copy (`staleIfError`). Memory is always used in front of it.
 */
export const agentCache: unique symbol = Symbol('@abbaspour/poppy-rs/agentCache')

/** The signature {@link customFetch} is called with. */
export type FetchImplementation = (
  url: string,
  options: { headers: Headers; method: 'GET'; redirect: 'manual'; signal: AbortSignal },
) => Promise<Response>

/** A Personal Agent's client metadata document (§4.1, CIMD). */
export interface ClientMetadata {
  client_id: string
  jwks_uri: string
  client_name?: string
  logo_uri?: string
  redirect_uris?: string[]
  [member: string]: unknown
}

/** A copy of a fetched document, as kept in memory and in an {@link AgentCacheStore}. */
export interface AgentCacheEntry {
  /** `agent`: client metadata and its key set. `directory`: a Web Bot Auth key directory. */
  kind: 'agent' | 'directory'
  /** The `client_id`, or the directory URL. Checked again on every read. */
  url: string
  /** For `agent` entries. */
  metadata?: ClientMetadata
  /** Public keys only. */
  keys: JWK[]
  /** When it was fetched, in milliseconds since the epoch. */
  fetchedAt: number
  /** How long it is fresh, in milliseconds. */
  maxAge: number
}

/** A shared store for {@link AgentCacheEntry} copies (see {@link agentCache}). */
export interface AgentCacheStore {
  /** Returns the entry stored under `key`, or `null`/`undefined`. */
  get(key: string): Promise<unknown>
  /** Stores `entry` under `key` for at least `ttlSeconds`. */
  put(key: string, entry: AgentCacheEntry, ttlSeconds: number): Promise<void>
}

/** Where a copy came from. `stale` means the agent's server failed and a recent copy was used. */
export interface Provenance {
  source: 'memory' | 'store' | 'fetched' | 'stale'
  /** Age of the copy in milliseconds. */
  age: number
  /** For `stale`: why the fetch failed. */
  reason?: string
}

/** A Personal Agent's verified-to-be-fetchable metadata and public keys. */
export interface ResolvedAgent {
  clientId: string
  metadata: ClientMetadata
  keys: readonly JWK[]
  provenance: Provenance
}

/** A Web Bot Auth key directory. */
export interface ResolvedDirectory {
  url: string
  keys: readonly JWK[]
  provenance: Provenance
}

/** Cache bounds in milliseconds. A document's `Cache-Control: max-age` is clamped to them. */
export interface CacheMaxAge {
  /** Defaults to 60000 (one minute). `no-store` and `no-cache` count as this. */
  min?: number
  /** Defaults to 3600000 (one hour). */
  max?: number
  /** Used when a document sends no `max-age`. Defaults to 300000 (five minutes). */
  default?: number
}

/** Options for {@link createAgentResolver}. */
export interface AgentResolverOptions {
  /** Timeout for each HTTP request, in milliseconds. Defaults to 5000. */
  timeoutDuration?: number
  /**
   * The shortest time between refetches of one document when a key isn't found, in milliseconds.
   * Failed fetches count too. Defaults to 30000 (guides, "Rotating keys").
   */
  cooldownDuration?: number
  /** Cache bounds. */
  cacheMaxAge?: CacheMaxAge
  /**
   * How old a copy may be and still be used when the agent's server fails (network, timeout, 5xx,
   * 429), in milliseconds. Never used after a 404 or a document this library refuses. Defaults to
   * 86400000 (24 hours), so a key the agent removed stops being trusted within a day.
   */
  staleIfError?: number
  /** Largest accepted response body, in bytes. Defaults to 102400. */
  maxResponseSize?: number
  /** How many documents to keep in memory. Defaults to 1000. */
  maxEntries?: number
  /** How many verified delegations to keep in memory. Defaults to 1000. Set to 0 to turn off. */
  delegationCacheSize?: number
  /**
   * Local development only: allow `http://localhost` and `http://127.0.0.1` URLs. Defaults to
   * `false`.
   */
  allowInsecure?: boolean
  /** Extra request headers. */
  headers?: Record<string, string>
  /** See {@link customFetch}. */
  [customFetch]?: FetchImplementation
  /** See {@link agentCache}. */
  [agentCache]?: AgentCacheStore
}

/** Returned by {@link createAgentResolver}. Create one and share it across requests. */
export interface AgentResolver {
  /** The agent's metadata and keys, from the freshest acceptable copy. */
  resolve(clientId: string): Promise<ResolvedAgent>
  /**
   * The key named `kid` in the agent's `jwks_uri`. When the copy doesn't have it, refetches once,
   * subject to `cooldownDuration`. Throws {@link errors.AgentMetadataError} when there is no such
   * key.
   */
  resolveKey(clientId: string, kid: string): Promise<{ agent: ResolvedAgent; jwk: JWK }>
  /** A Web Bot Auth key directory. */
  directory(url: string): Promise<ResolvedDirectory>
  /**
   * The first key in a directory for which `match` returns true. When there's none, refetches
   * once, subject to `cooldownDuration`.
   */
  directoryKey(
    url: string,
    match: (jwk: JWK) => boolean | Promise<boolean>,
  ): Promise<{ directory: ResolvedDirectory; jwk: JWK }>
  /** Fetches the agent's documents now, ignoring the cache and the cooldown. */
  reload(clientId: string): Promise<ResolvedAgent>
  /** Forgets this instance's in-memory copy of a document. A shared store keeps its own. */
  evict(url: string): void
}

type Kind = AgentCacheEntry['kind']

function freshFor(cacheControl: string | null, bounds: Required<CacheMaxAge>): number {
  if (!cacheControl) return bounds.default
  const cc = cacheControl.toLowerCase()
  if (/(^|,)\s*(no-store|no-cache)\b/.test(cc)) return bounds.min
  const m = /(^|,)\s*max-age\s*=\s*"?(\d+)"?/.exec(cc)
  if (!m) return bounds.default
  return Math.min(bounds.max, Math.max(bounds.min, Number(m[2]) * 1000))
}

function publicKeys(value: unknown): JWK[] | undefined {
  if (!isObject(value) || !Array.isArray(value.keys)) return undefined
  // The key set contains only public keys (§4.1); anything else is ignored.
  return value.keys.filter(
    (k): k is JWK =>
      isObject(k) && typeof k.kty === 'string' && k.kty !== 'oct' && !('d' in k) && !('k' in k),
  )
}

function isEntry(value: unknown, kind: Kind, url: string): value is AgentCacheEntry {
  if (!isObject(value)) return false
  return (
    value.kind === kind &&
    value.url === url &&
    typeof value.fetchedAt === 'number' &&
    typeof value.maxAge === 'number' &&
    Array.isArray(value.keys) &&
    (kind === 'directory' || isObject(value.metadata))
  )
}

async function readLimited(res: Response, max: number, url: string): Promise<Uint8Array> {
  const length = Number(res.headers.get('content-length'))
  if (Number.isFinite(length) && length > max) {
    await res.body?.cancel().catch(() => undefined)
    throw new AgentMetadataError(`GET ${url} is larger than ${max} bytes`, { reason: 'invalid' })
  }
  if (!res.body) return new Uint8Array()
  const reader = res.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > max) {
      await reader.cancel().catch(() => undefined)
      throw new AgentMetadataError(`GET ${url} is larger than ${max} bytes`, { reason: 'invalid' })
    }
    chunks.push(value)
  }
  const out = new Uint8Array(total)
  let offset = 0
  for (const c of chunks) {
    out.set(c, offset)
    offset += c.byteLength
  }
  return out
}

/**
 * Creates a resolver. Options are checked now and throw `TypeError` when invalid.
 *
 * @param options Cache, fetch and safety options.
 */
export function createAgentResolver(options: AgentResolverOptions = {}): AgentResolver {
  const timeout = validateMillis('timeoutDuration', options.timeoutDuration ?? 5_000)
  const cooldown = validateMillis('cooldownDuration', options.cooldownDuration ?? 30_000)
  const staleIfError = validateMillis('staleIfError', options.staleIfError ?? 86_400_000)
  const maxSize = validateMillis('maxResponseSize', options.maxResponseSize ?? 102_400)
  const bounds: Required<CacheMaxAge> = {
    min: validateMillis('cacheMaxAge.min', options.cacheMaxAge?.min ?? 60_000),
    max: validateMillis('cacheMaxAge.max', options.cacheMaxAge?.max ?? 3_600_000),
    default: validateMillis('cacheMaxAge.default', options.cacheMaxAge?.default ?? 300_000),
  }
  if (bounds.min > bounds.max)
    throw new TypeError('"cacheMaxAge.min" must not exceed "cacheMaxAge.max"')
  const maxEntries = validateMillis('maxEntries', options.maxEntries ?? 1000)
  const delegationCacheSize = validateMillis(
    'delegationCacheSize',
    options.delegationCacheSize ?? 1000,
  )
  const allowInsecure = options.allowInsecure === true
  const store = options[agentCache]
  const fetchImpl = options[customFetch]
  if (fetchImpl !== undefined && typeof fetchImpl !== 'function') {
    throw new TypeError('[customFetch] must be a function')
  }
  if (store !== undefined && (typeof store.get !== 'function' || typeof store.put !== 'function')) {
    throw new TypeError('[agentCache] must have get and put methods')
  }

  const headers = new Headers(options.headers)
  if (!headers.has('accept')) headers.set('accept', 'application/json')
  const nav = (globalThis as { navigator?: { userAgent?: string } }).navigator
  if (!headers.has('user-agent') && !nav?.userAgent?.startsWith('Mozilla/5.0 ')) {
    headers.set('user-agent', '@abbaspour/poppy-rs')
  }

  const memory = new Lru<string, AgentCacheEntry>(Math.max(1, maxEntries))
  const attempts = new Lru<string, number>(Math.max(1, maxEntries))
  const pending = new Map<string, Promise<AgentCacheEntry>>()

  async function getJson(url: URL): Promise<{ body: unknown; maxAge: number }> {
    let res: Response
    // Called unbound: in Workers the built-in fetch throws "Illegal invocation" when `this` isn't
    // the global scope.
    const doFetch: FetchImplementation = fetchImpl ?? ((u, o) => fetch(u, o))
    try {
      res = await doFetch(url.href, {
        method: 'GET',
        headers: new Headers(headers),
        // CIMD §5 and Poppy §5.3: never follow redirects
        redirect: 'manual',
        signal: AbortSignal.timeout(timeout),
      })
    } catch (err) {
      const why = err instanceof Error ? `${err.name}: ${err.message}` : String(err)
      throw new AgentMetadataError(`GET ${url.href} failed (${why})`, {
        transient: true,
        cause: err,
      })
    }
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => undefined)
      const transient = res.status >= 500 || res.status === 429
      const what =
        res.status >= 300 && res.status < 400
          ? 'redirected, and redirects are refused'
          : `returned HTTP ${res.status}`
      throw new AgentMetadataError(`GET ${url.href} ${what}`, { transient, reason: 'invalid' })
    }
    let bytes: Uint8Array
    try {
      bytes = await readLimited(res, maxSize, url.href)
    } catch (err) {
      if (err instanceof AgentMetadataError) throw err
      throw new AgentMetadataError(`GET ${url.href} failed while reading`, {
        transient: true,
        cause: err,
      })
    }
    try {
      const body: unknown = JSON.parse(new TextDecoder().decode(bytes))
      return { body, maxAge: freshFor(res.headers.get('cache-control'), bounds) }
    } catch (err) {
      throw new AgentMetadataError(`GET ${url.href} didn't return JSON`, {
        cause: err,
        reason: 'invalid',
      })
    }
  }

  async function fetchAgent(clientId: string, now: number): Promise<AgentCacheEntry> {
    const clientUrl = assertFetchableUrl(clientId, { allowInsecure })
    const doc = await getJson(clientUrl)
    const metadata = doc.body
    if (!isObject(metadata)) {
      throw new AgentMetadataError('client metadata is not a JSON object', { reason: 'invalid' })
    }
    // §4.1: client_id MUST equal the URL the document was fetched from
    if (metadata.client_id !== clientId) {
      throw new AgentMetadataError("the metadata's client_id isn't the URL it was fetched from", {
        reason: 'mismatch',
      })
    }
    if (typeof metadata.jwks_uri !== 'string') {
      throw new AgentMetadataError('client metadata has no jwks_uri', { reason: 'missing' })
    }
    // §4.1: jwks_uri MUST be an HTTPS URL on the same domain as client_id
    const jwksUrl = assertFetchableUrl(metadata.jwks_uri, { allowInsecure })
    if (!isSameDomain(jwksUrl, clientUrl)) {
      throw new AgentMetadataError("jwks_uri isn't on the same domain as client_id", {
        reason: 'mismatch',
      })
    }
    const set = await getJson(jwksUrl)
    const keys = publicKeys(set.body)
    if (!keys)
      throw new AgentMetadataError("jwks_uri didn't return a JWK Set", { reason: 'invalid' })
    return {
      kind: 'agent',
      url: clientId,
      metadata: metadata as ClientMetadata,
      keys,
      fetchedAt: now,
      maxAge: Math.min(doc.maxAge, set.maxAge),
    }
  }

  async function fetchDirectory(url: string, now: number): Promise<AgentCacheEntry> {
    const parsed = assertFetchableUrl(url, { allowInsecure })
    const doc = await getJson(parsed)
    const keys = publicKeys(doc.body)
    if (!keys)
      throw new AgentMetadataError("the key directory isn't a JWK Set", { reason: 'invalid' })
    return { kind: 'directory', url, keys, fetchedAt: now, maxAge: doc.maxAge }
  }

  function storeKey(kind: Kind, url: string): Promise<string> {
    return sha256hex(url).then((h) => `${kind}:${h}`)
  }

  async function load(kind: Kind, url: string): Promise<AgentCacheEntry> {
    const run = async () => {
      const entry =
        kind === 'agent' ? await fetchAgent(url, Date.now()) : await fetchDirectory(url, Date.now())
      memory.set(`${kind} ${url}`, entry)
      if (store) {
        const ttl = Math.max(60, Math.ceil(Math.max(entry.maxAge, staleIfError) / 1000))
        // a copy that can't be stored only costs the other instances a fetch
        await store.put(await storeKey(kind, url), entry, ttl).catch(() => undefined)
      }
      return entry
    }
    // On Workers a promise from another request can't be awaited, so fetches aren't shared there.
    if (isolatesRequests()) return run()
    const key = `${kind} ${url}`
    let p = pending.get(key)
    if (!p) {
      p = run().finally(() => pending.delete(key))
      pending.set(key, p)
    }
    return p
  }

  async function get(
    kind: Kind,
    url: string,
    mode: 'normal' | 'refresh' | 'reload',
  ): Promise<{ entry: AgentCacheEntry; provenance: Provenance }> {
    const now = Date.now()
    const memKey = `${kind} ${url}`
    let entry = memory.get(memKey)
    let source: Provenance['source'] = 'memory'
    if (store && mode !== 'reload' && (!entry || now - entry.fetchedAt >= entry.maxAge)) {
      const stored = await store.get(await storeKey(kind, url)).catch(() => undefined)
      if (isEntry(stored, kind, url) && (!entry || stored.fetchedAt > entry.fetchedAt)) {
        entry = stored
        source = 'store'
        memory.set(memKey, stored)
      }
    }
    const age = entry ? now - entry.fetchedAt : Infinity
    if (entry && mode === 'normal' && age < entry.maxAge) {
      return { entry, provenance: { source, age } }
    }
    if (entry && mode === 'refresh') {
      const last = attempts.get(memKey) ?? -Infinity
      if (now - last < cooldown || age < cooldown) return { entry, provenance: { source, age } }
    }
    attempts.set(memKey, now)
    try {
      const fresh = await load(kind, url)
      return {
        entry: fresh,
        provenance: { source: 'fetched', age: Math.max(0, Date.now() - fresh.fetchedAt) },
      }
    } catch (err) {
      if (err instanceof AgentMetadataError && err.transient && entry && age < staleIfError) {
        return { entry, provenance: { source: 'stale', age, reason: err.message } }
      }
      throw err
    }
  }

  const toAgent = (e: AgentCacheEntry, provenance: Provenance): ResolvedAgent => ({
    clientId: e.url,
    metadata: e.metadata!,
    keys: e.keys,
    provenance,
  })
  const toDirectory = (e: AgentCacheEntry, provenance: Provenance): ResolvedDirectory => ({
    url: e.url,
    keys: e.keys,
    provenance,
  })

  const resolver: AgentResolver = {
    async resolve(clientId) {
      const { entry, provenance } = await get('agent', clientId, 'normal')
      return toAgent(entry, provenance)
    },
    async resolveKey(clientId, kid) {
      let { entry, provenance } = await get('agent', clientId, 'normal')
      let jwk = entry.keys.find((k) => k.kid === kid)
      if (!jwk) {
        // the agent may have rotated its keys since this copy was made
        ;({ entry, provenance } = await get('agent', clientId, 'refresh'))
        jwk = entry.keys.find((k) => k.kid === kid)
      }
      if (!jwk) {
        throw new AgentMetadataError(`no key with kid "${kid}" in the agent's jwks_uri`, {
          reason: 'missing',
        })
      }
      return { agent: toAgent(entry, provenance), jwk }
    },
    async directory(url) {
      const { entry, provenance } = await get('directory', url, 'normal')
      return toDirectory(entry, provenance)
    },
    async directoryKey(url, match) {
      const find = async (keys: readonly JWK[]) => {
        for (const k of keys) if (await match(k)) return k
        return undefined
      }
      let { entry, provenance } = await get('directory', url, 'normal')
      let jwk = await find(entry.keys)
      if (!jwk) {
        ;({ entry, provenance } = await get('directory', url, 'refresh'))
        jwk = await find(entry.keys)
      }
      if (!jwk) throw new AgentMetadataError(`no matching key in ${url}`, { reason: 'missing' })
      return { directory: toDirectory(entry, provenance), jwk }
    },
    async reload(clientId) {
      const { entry, provenance } = await get('agent', clientId, 'reload')
      return toAgent(entry, provenance)
    },
    evict(url) {
      memory.delete(`agent ${url}`)
      memory.delete(`directory ${url}`)
      attempts.delete(`agent ${url}`)
      attempts.delete(`directory ${url}`)
    },
  }
  internals.set(resolver, { delegations: new Lru(Math.max(0, delegationCacheSize)) })
  return resolver
}
