import { describe, expect, it } from 'vitest'
import { isCompatibleVersion, parsePoppyExtensions, parsePoppyVersion } from '../src/index.js'
import { parseDictionary, parseList, serializeInnerList, serializeMember } from '../src/lib/sf.js'

describe('structured fields (RFC 9651)', () => {
  it('round-trips a Signature-Input dictionary', () => {
    const v =
      'sig1=("@authority" "signature-agent";key="agent1");created=1735689600;expires=1735693200;keyid="abc";tag="web-bot-auth"'
    const m = parseDictionary(v).get('sig1')!
    expect(m.kind).toBe('inner')
    expect(`sig1=${serializeMember(m)}`).toBe(v)
  })

  it('parses lists, tokens, booleans, decimals and byte sequences', () => {
    const [a, b, c, d] = parseList('foo;x, ?0, 1.5, :aGVsbG8=:')
    expect(a).toMatchObject({ value: { type: 'token', value: 'foo' } })
    expect(a?.kind === 'item' && a.params.get('x')).toEqual({ type: 'boolean', value: true })
    expect(b).toMatchObject({ value: { type: 'boolean', value: false } })
    expect(c).toMatchObject({ value: { type: 'decimal', value: 1.5 } })
    expect(d?.kind === 'item' && new TextDecoder().decode(d.value.value as Uint8Array)).toBe(
      'hello',
    )
  })

  it('refuses malformed values', () => {
    for (const v of ['"unterminated', 'a,', '("a" "b"', 'A=1', '1.2345']) {
      expect(() => (v.includes('=') ? parseDictionary(v) : parseList(v))).toThrow()
    }
  })

  it('normalizes whitespace when re-serializing an inner list', () => {
    const m = parseDictionary('s=(  "a"   "b"  );x=1').get('s')!
    expect(m.kind === 'inner' && serializeInnerList(m)).toBe('("a" "b");x=1')
  })
})

describe('Poppy-Version (§3.4)', () => {
  it('parses major.minor only', () => {
    expect(parsePoppyVersion(' 1.0 ')).toEqual({ major: 1, minor: 0, raw: '1.0' })
    for (const v of ['1', '1.0.0', 'v1.0', '01.0', '', null])
      expect(parsePoppyVersion(v)).toBeUndefined()
  })
  it('treats same-major versions as compatible from 1.0, and needs the same minor before', () => {
    const v = (s: string) => parsePoppyVersion(s)!
    expect(isCompatibleVersion(v('1.0'), v('1.3'))).toBe(true)
    expect(isCompatibleVersion(v('1.0'), v('2.0'))).toBe(false)
    expect(isCompatibleVersion(v('0.4'), v('0.3'))).toBe(false)
  })
  it('parses Poppy-Extensions and ignores members that are not strings', () => {
    const ext = parsePoppyExtensions('"operations";v="3", links, "ucp";v=1;beta')
    expect([...ext.keys()]).toEqual(['operations', 'ucp'])
    expect(ext.get('ucp')).toEqual({ v: 1, params: { v: 1, beta: true } })
  })
})
