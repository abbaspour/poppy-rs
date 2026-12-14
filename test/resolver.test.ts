import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  type AgentCacheEntry,
  type AgentCacheStore,
  agentCache,
  assertFetchableUrl,
  createAgentResolver,
  customFetch,
  errors,
} from '../src/index.js'
import { type TestAgent, createTestAgent } from '../src/testing/index.js'

let agent: TestAgent
const T0 = new Date('2026-12-14T00:00:00Z')

beforeEach(async () => {
  agent = await createTestAgent()
  vi.useFakeTimers({ toFake: ['Date'], now: T0 })
})
afterEach(() => {
  vi.useRealTimers()
})

const advance = (ms: number) => vi.setSystemTime(new Date(Date.now() + ms))

class MemoryStore implements AgentCacheStore {
  readonly map = new Map<string, AgentCacheEntry>()
  async get(key: string) {
    return this.map.get(key) ?? null
  }
  async put(key: string, entry: AgentCacheEntry) {
    this.map.set(key, structuredClone(entry))
  }
}

describe('createAgentResolver', () => {
  it('fetches the metadata and its jwks_uri once, then serves from memory while fresh', async () => {
    const r = createAgentResolver({ [customFetch]: agent.fetch })
    const a = await r.resolve(agent.clientId)
    expect(a.provenance.source).toBe('fetched')
    expect(agent.calls).toEqual([agent.clientId, agent.jwksUri])
    advance(60_000)
    expect((await r.resolve(agent.clientId)).provenance.source).toBe('memory')
    expect(agent.calls).toHaveLength(2)
    advance(300_000) // past the 5 minute default
    expect((await r.resolve(agent.clientId)).provenance.source).toBe('fetched')
    expect(agent.calls).toHaveLength(4)
  })

  it('honours Cache-Control within the bounds', async () => {
    agent.docs.get(agent.clientId)!.headers = { 'cache-control': 'max-age=0' }
    const r = createAgentResolver({ [customFetch]: agent.fetch })
    await r.resolve(agent.clientId)
    advance(59_000) // no-store and tiny max-age count as the one-minute minimum
    await r.resolve(agent.clientId)
    expect(agent.calls).toHaveLength(2)
    advance(2_000)
    await r.resolve(agent.clientId)
    expect(agent.calls).toHaveLength(4)
  })

  it('refetches once for an unknown kid, then waits for the cooldown', async () => {
    const r = createAgentResolver({ [customFetch]: agent.fetch, cooldownDuration: 30_000 })
    await r.resolve(agent.clientId)
    advance(31_000)
    await expect(r.resolveKey(agent.clientId, 'rotated')).rejects.toBeInstanceOf(
      errors.AgentMetadataError,
    )
    expect(agent.calls).toHaveLength(4)
    await expect(r.resolveKey(agent.clientId, 'rotated')).rejects.toBeInstanceOf(
      errors.AgentMetadataError,
    )
    expect(agent.calls).toHaveLength(4) // cooling down
    advance(31_000)
    agent.docs.set(agent.jwksUri, { body: { keys: [{ ...agent.rootJwk, kid: 'rotated' }] } })
    expect((await r.resolveKey(agent.clientId, 'rotated')).jwk.kid).toBe('rotated')
  })

  it('uses a recent copy when the agent is down, but not after a 404', async () => {
    const r = createAgentResolver({ [customFetch]: agent.fetch })
    await r.resolve(agent.clientId)
    advance(10 * 60_000)
    agent.docs.set(agent.clientId, { body: '', status: 503 })
    const stale = await r.resolve(agent.clientId)
    expect(stale.provenance).toMatchObject({ source: 'stale' })
    agent.docs.delete(agent.clientId)
    advance(10 * 60_000)
    await expect(r.resolve(agent.clientId)).rejects.toMatchObject({ transient: false })
  })

  it('never uses a copy older than staleIfError', async () => {
    const r = createAgentResolver({ [customFetch]: agent.fetch, staleIfError: 3_600_000 })
    await r.resolve(agent.clientId)
    advance(2 * 3_600_000)
    agent.docs.set(agent.clientId, { body: '', status: 500 })
    await expect(r.resolve(agent.clientId)).rejects.toMatchObject({ transient: true })
  })

  it('shares copies through a store', async () => {
    const store = new MemoryStore()
    const first = createAgentResolver({ [customFetch]: agent.fetch, [agentCache]: store })
    await first.resolve(agent.clientId)
    expect(store.map.size).toBe(1)
    const second = createAgentResolver({ [customFetch]: agent.fetch, [agentCache]: store })
    expect((await second.resolve(agent.clientId)).provenance.source).toBe('store')
    expect(agent.calls).toHaveLength(2)
  })

  it('ignores a stored copy for another URL', async () => {
    const store = new MemoryStore()
    await createAgentResolver({ [customFetch]: agent.fetch, [agentCache]: store }).resolve(
      agent.clientId,
    )
    const [k, v] = [...store.map][0]!
    store.map.set(k, { ...v, url: 'https://evil.example/agent.json' })
    const r = createAgentResolver({ [customFetch]: agent.fetch, [agentCache]: store })
    expect((await r.resolve(agent.clientId)).provenance.source).toBe('fetched')
  })

  it('refuses a response over maxResponseSize', async () => {
    agent.docs.set(agent.jwksUri, { body: { keys: [], pad: 'x'.repeat(2000) } })
    const r = createAgentResolver({ [customFetch]: agent.fetch, maxResponseSize: 1000 })
    await expect(r.resolve(agent.clientId)).rejects.toThrow(/larger than/)
  })

  it('drops private and symmetric keys from a key set', async () => {
    agent.docs.set(agent.jwksUri, {
      body: {
        keys: [
          agent.rootJwk,
          { ...agent.rootJwk, kid: 'priv', d: 'secret' },
          { kty: 'oct', k: 'c2VjcmV0', kid: 'sym' },
        ],
      },
    })
    const r = createAgentResolver({ [customFetch]: agent.fetch })
    expect((await r.resolve(agent.clientId)).keys.map((k) => k.kid)).toEqual([agent.rootJwk.kid])
  })

  it('evicts and reloads', async () => {
    const r = createAgentResolver({ [customFetch]: agent.fetch })
    await r.resolve(agent.clientId)
    r.evict(agent.clientId)
    await r.resolve(agent.clientId)
    await r.reload(agent.clientId)
    expect(agent.calls).toHaveLength(6)
  })
})

describe('assertFetchableUrl (§3)', () => {
  const refused = [
    'http://agent.example/agent.json',
    'https://127.0.0.1/agent.json',
    'https://[::1]/agent.json',
    'https://localhost/agent.json',
    'https://intranet/agent.json',
    'https://printer.local/agent.json',
    'https://db.internal/agent.json',
    'https://agent.example:8443/agent.json',
    'https://user:pw@agent.example/agent.json',
    'https://agent.example/agent.json#x',
    'not a url',
  ]
  for (const url of refused) {
    it(`refuses ${url}`, () => {
      expect(() => assertFetchableUrl(url)).toThrow(errors.AgentMetadataError)
    })
  }
  it('accepts a public HTTPS URL', () => {
    expect(assertFetchableUrl('https://agent.example/agent.json').host).toBe('agent.example')
  })
  it('allows http://localhost only with allowInsecure', () => {
    expect(
      assertFetchableUrl('http://localhost:8788/agent.json', { allowInsecure: true }).port,
    ).toBe('8788')
    expect(() =>
      assertFetchableUrl('http://agent.example/agent.json', { allowInsecure: true }),
    ).toThrow()
  })
})
