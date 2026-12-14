/**
 * Cloudflare Workers KV adapters: a shared cache for agents' documents, and a best-effort `jti`
 * replay check. Typed structurally, so `@cloudflare/workers-types` isn't needed.
 *
 * @example
 *
 * ```ts
 * import { env } from 'cloudflare:workers'
 * import { agentCache, createAgentResolver } from '@abbaspour/poppy-rs'
 * import { kvAgentCache, kvReplay } from '@abbaspour/poppy-rs/cloudflare'
 *
 * const agents = createAgentResolver({ [agentCache]: kvAgentCache(env.CACHE) })
 * const replay = kvReplay(env.CACHE)
 * ```
 *
 * @module
 */
import type { AgentCacheEntry, AgentCacheStore } from '../agent/resolver.js'
import type { ReplayCheck } from '../verify.js'

/** The parts of a `KVNamespace` these adapters use. */
export interface KVNamespaceLike {
  get(key: string, type: 'json'): Promise<unknown>
  get(key: string): Promise<string | null>
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>
}

/** KV can't keep anything for less than 60 seconds. */
const MIN_TTL = 60

/**
 * A shared {@link AgentCacheStore} in Workers KV. Keys are hashed, so they stay short.
 *
 * @param kv The namespace.
 * @param options.prefix Key prefix. Defaults to `poppy-rs:`.
 */
export function kvAgentCache(kv: KVNamespaceLike, options?: { prefix?: string }): AgentCacheStore {
  const prefix = options?.prefix ?? 'poppy-rs:'
  return {
    get: (key) => kv.get(`${prefix}${key}`, 'json'),
    put: (key: string, entry: AgentCacheEntry, ttlSeconds: number) =>
      kv.put(`${prefix}${key}`, JSON.stringify(entry), {
        expirationTtl: Math.max(MIN_TTL, Math.ceil(ttlSeconds)),
      }),
  }
}

/**
 * A `jti` replay check in Workers KV.
 *
 * > [!WARNING]\
 * > KV is eventually consistent, so two requests with the same `jti` at different locations may
 * > both pass. Use a Durable Object or a database with an atomic insert for a strict check.
 *
 * @param kv The namespace.
 * @param options.prefix Key prefix. Defaults to `poppy-rs:jti:`.
 */
export function kvReplay(kv: KVNamespaceLike, options?: { prefix?: string }): ReplayCheck {
  const prefix = options?.prefix ?? 'poppy-rs:jti:'
  return async (key, ttlSeconds) => {
    const k = `${prefix}${key}`
    if ((await kv.get(k)) !== null) return true
    await kv.put(k, '1', { expirationTtl: Math.max(MIN_TTL, Math.ceil(ttlSeconds)) })
    return false
  }
}
