import {describe, expect, it} from 'vitest'
import {agentCache, createAgentResolver, customFetch} from '../src/index.js'
import {type KVNamespaceLike, kvAgentCache, kvReplay} from '../src/adapters/cloudflare.js'
import {createTestAgent} from '../src/testing/index.js'

function fakeKv(): KVNamespaceLike & { map: Map<string, { value: string; ttl?: number }> } {
    const map = new Map<string, { value: string; ttl?: number }>()

    async function get(key: string): Promise<string | null>
    async function get(key: string, type: 'json'): Promise<unknown>
    async function get(key: string, type?: 'json'): Promise<unknown> {
        const v = map.get(key)
        if (!v) return null
        return type === 'json' ? JSON.parse(v.value) : v.value
    }

    return {
        map,
        get,
        async put(key, value, options) {
            map.set(key, {value, ...(options?.expirationTtl !== undefined ? {ttl: options.expirationTtl} : {})})
        },
    }
}

describe('Workers KV adapters', () => {
    it('kvAgentCache shares documents between resolvers', async () => {
        const agent = await createTestAgent()
        const kv = fakeKv()
        await createAgentResolver({[customFetch]: agent.fetch, [agentCache]: kvAgentCache(kv)}).resolve(agent.clientId)
        const [k, v] = [...kv.map][0]!
        expect(k).toMatch(/^poppy-rs:agent:[0-9a-f]{64}$/)
        expect(v.ttl).toBeGreaterThanOrEqual(60)
        const again = await createAgentResolver({
            [customFetch]: agent.fetch,
            [agentCache]: kvAgentCache(kv)
        }).resolve(agent.clientId)
        expect(again.provenance.source).toBe('store')
    })

    it('kvReplay remembers a key for at least 60 seconds', async () => {
        const kv = fakeKv()
        const replay = kvReplay(kv)
        expect(await replay('k', 10)).toBe(false)
        expect(await replay('k', 10)).toBe(true)
        expect(kv.map.get('poppy-rs:jti:k')?.ttl).toBe(60)
    })
})
