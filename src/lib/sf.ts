/**
 * Structured Field Values for HTTP (RFC 9651): the parsing and serialization this library needs for
 * `Poppy-Extensions` (a List), `Signature-Input` / `Signature` / `Signature-Agent` (Dictionaries) and
 * RFC 9421 component identifiers.
 *
 * @internal
 * @module
 */

export type BareItem =
  | { type: 'integer'; value: number }
  | { type: 'decimal'; value: number }
  | { type: 'string'; value: string }
  | { type: 'token'; value: string }
  | { type: 'binary'; value: Uint8Array }
  | { type: 'boolean'; value: boolean }
  | { type: 'date'; value: number }
  | { type: 'displaystring'; value: string }

export type Parameters = Map<string, BareItem>

export interface Item {
  kind: 'item'
  value: BareItem
  params: Parameters
}

export interface InnerList {
  kind: 'inner'
  items: Item[]
  params: Parameters
}

export type Member = Item | InnerList

/** Thrown when a field value does not parse (RFC 9651 §4.2: the field is then ignored). */
export class StructuredFieldError extends Error {
  override name = 'StructuredFieldError'
}

const LCALPHA = /[a-z]/
const DIGIT = /[0-9]/
const ALPHA = /[A-Za-z]/
const TCHAR = /[!#$%&'*+\-.^_`|~0-9A-Za-z]/
const KEYCHAR = /[a-z0-9_\-.*]/
const B64CHAR = /[A-Za-z0-9+/=]/

class Parser {
  readonly s: string
  i = 0

  constructor(input: string) {
    this.s = input
  }

  get done(): boolean {
    return this.i >= this.s.length
  }

  peek(): string {
    return this.s[this.i] ?? ''
  }

  fail(what: string): never {
    throw new StructuredFieldError(`${what} at offset ${this.i}`)
  }

  skipSP(): void {
    while (this.peek() === ' ') this.i++
  }

  skipOWS(): void {
    while (this.peek() === ' ' || this.peek() === '\t') this.i++
  }

  key(): string {
    const c = this.peek()
    if (!LCALPHA.test(c) && c !== '*') this.fail('expected a key')
    let out = ''
    while (!this.done && KEYCHAR.test(this.peek())) out += this.s[this.i++]
    return out
  }

  params(): Parameters {
    const params: Parameters = new Map()
    while (this.peek() === ';') {
      this.i++
      this.skipSP()
      const k = this.key()
      let v: BareItem = { type: 'boolean', value: true }
      if (this.peek() === '=') {
        this.i++
        v = this.bareItem()
      }
      params.set(k, v)
    }
    return params
  }

  bareItem(): BareItem {
    const c = this.peek()
    if (c === '-' || DIGIT.test(c)) return this.number()
    if (c === '"') return { type: 'string', value: this.string() }
    if (c === '*' || ALPHA.test(c)) return { type: 'token', value: this.token() }
    if (c === ':') return { type: 'binary', value: this.binary() }
    if (c === '?') return { type: 'boolean', value: this.boolean() }
    if (c === '@') {
      this.i++
      const n = this.number()
      if (n.type !== 'integer') this.fail('a date must be an integer')
      return { type: 'date', value: n.value }
    }
    if (c === '%') return { type: 'displaystring', value: this.displayString() }
    this.fail('expected a bare item')
  }

  number(): BareItem {
    let sign = 1
    if (this.peek() === '-') {
      sign = -1
      this.i++
    }
    if (!DIGIT.test(this.peek())) this.fail('expected a digit')
    let num = ''
    let decimal = false
    while (!this.done) {
      const c = this.peek()
      if (DIGIT.test(c)) num += c
      else if (c === '.' && !decimal) {
        if (num.length > 12) this.fail('decimal too long')
        num += c
        decimal = true
      } else break
      this.i++
      if (!decimal && num.length > 15) this.fail('integer too long')
      if (decimal && num.length > 16) this.fail('decimal too long')
    }
    if (decimal) {
      if (num.endsWith('.')) this.fail('decimal ends with a dot')
      if (num.length - num.indexOf('.') - 1 > 3) this.fail('decimal has too many fraction digits')
      return { type: 'decimal', value: sign * Number(num) }
    }
    return { type: 'integer', value: sign * Number(num) }
  }

  string(): string {
    this.i++ // opening quote
    let out = ''
    while (!this.done) {
      const c = this.s[this.i++]!
      if (c === '\\') {
        const n = this.s[this.i++]
        if (n !== '"' && n !== '\\') this.fail('bad escape in string')
        out += n
      } else if (c === '"') return out
      else {
        const code = c.charCodeAt(0)
        if (code < 0x20 || code > 0x7e) this.fail('bad character in string')
        out += c
      }
    }
    this.fail('unterminated string')
  }

  token(): string {
    let out = this.s[this.i++]!
    while (!this.done && (TCHAR.test(this.peek()) || this.peek() === ':' || this.peek() === '/')) {
      out += this.s[this.i++]
    }
    return out
  }

  binary(): Uint8Array {
    this.i++ // opening colon
    let b64 = ''
    while (!this.done && this.peek() !== ':') {
      if (!B64CHAR.test(this.peek())) this.fail('bad character in byte sequence')
      b64 += this.s[this.i++]
    }
    if (this.peek() !== ':') this.fail('unterminated byte sequence')
    this.i++
    try {
      return decodeBase64(b64)
    } catch {
      this.fail('bad base64 in byte sequence')
    }
  }

  boolean(): boolean {
    this.i++ // '?'
    const c = this.s[this.i++]
    if (c === '1') return true
    if (c === '0') return false
    this.fail('bad boolean')
  }

  displayString(): string {
    this.i++ // '%'
    if (this.s[this.i++] !== '"') this.fail('expected a quote')
    const bytes: number[] = []
    while (!this.done) {
      const c = this.s[this.i++]!
      if (c === '%') {
        const hex = this.s.slice(this.i, this.i + 2)
        if (!/^[0-9a-f]{2}$/.test(hex)) this.fail('bad percent-encoding')
        bytes.push(parseInt(hex, 16))
        this.i += 2
      } else if (c === '"') {
        try {
          return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(
            new Uint8Array(bytes),
          )
        } catch {
          this.fail('display string is not UTF-8')
        }
      } else {
        const code = c.charCodeAt(0)
        if (code < 0x20 || code > 0x7e) this.fail('bad character in display string')
        bytes.push(code)
      }
    }
    this.fail('unterminated display string')
  }

  item(): Item {
    const value = this.bareItem()
    return { kind: 'item', value, params: this.params() }
  }

  innerList(): InnerList {
    this.i++ // '('
    const items: Item[] = []
    while (!this.done) {
      this.skipSP()
      if (this.peek() === ')') {
        this.i++
        return { kind: 'inner', items, params: this.params() }
      }
      items.push(this.item())
      const c = this.peek()
      if (c !== ' ' && c !== ')') this.fail('expected a space or a closing parenthesis')
    }
    this.fail('unterminated inner list')
  }

  member(): Member {
    return this.peek() === '(' ? this.innerList() : this.item()
  }

  /** After a member: end of input, or a comma followed by another member. */
  next(): boolean {
    this.skipOWS()
    if (this.done) return false
    if (this.peek() !== ',') this.fail('expected a comma')
    this.i++
    this.skipOWS()
    if (this.done) this.fail('trailing comma')
    return true
  }
}

function start(input: string): Parser {
  const p = new Parser(input.replace(/^ +| +$/g, ''))
  return p
}

/** Parses a List (RFC 9651 §4.2.1). Throws {@link StructuredFieldError}. */
export function parseList(input: string): Member[] {
  const p = start(input)
  const out: Member[] = []
  if (p.done) return out
  do out.push(p.member())
  while (p.next())
  return out
}

/** Parses a Dictionary (RFC 9651 §4.2.2). Throws {@link StructuredFieldError}. */
export function parseDictionary(input: string): Map<string, Member> {
  const p = start(input)
  const out = new Map<string, Member>()
  if (p.done) return out
  do {
    const k = p.key()
    if (p.peek() === '=') {
      p.i++
      out.set(k, p.member())
    } else {
      out.set(k, { kind: 'item', value: { type: 'boolean', value: true }, params: p.params() })
    }
  } while (p.next())
  return out
}

/** Parses an Item (RFC 9651 §4.2.3). Throws {@link StructuredFieldError}. */
export function parseItem(input: string): Item {
  const p = start(input)
  const item = p.item()
  if (!p.done) p.fail('trailing characters')
  return item
}

function serializeKey(k: string): string {
  if (!/^[a-z*][a-z0-9_\-.*]*$/.test(k)) throw new StructuredFieldError(`bad key ${k}`)
  return k
}

export function serializeBareItem(v: BareItem): string {
  switch (v.type) {
    case 'integer':
      if (!Number.isInteger(v.value) || Math.abs(v.value) > 999_999_999_999_999) {
        throw new StructuredFieldError('bad integer')
      }
      return String(v.value)
    case 'decimal': {
      const r = Math.round(v.value * 1000) / 1000
      const s = String(r)
      return s.includes('.') ? s : `${s}.0`
    }
    case 'string':
      if (/[^\x20-\x7e]/.test(v.value)) throw new StructuredFieldError('bad character in string')
      return `"${v.value.replace(/[\\"]/g, (c) => `\\${c}`)}"`
    case 'token':
      return v.value
    case 'binary':
      return `:${encodeBase64(v.value)}:`
    case 'boolean':
      return v.value ? '?1' : '?0'
    case 'date':
      return `@${v.value}`
    case 'displaystring': {
      let out = '%"'
      for (const b of new TextEncoder().encode(v.value)) {
        out +=
          b === 0x25 || b === 0x22 || b < 0x20 || b > 0x7e
            ? `%${b.toString(16).padStart(2, '0')}`
            : String.fromCharCode(b)
      }
      return `${out}"`
    }
  }
}

export function serializeParams(params: Parameters): string {
  let out = ''
  for (const [k, v] of params) {
    out += `;${serializeKey(k)}`
    if (!(v.type === 'boolean' && v.value)) out += `=${serializeBareItem(v)}`
  }
  return out
}

export function serializeItem(item: Item): string {
  return serializeBareItem(item.value) + serializeParams(item.params)
}

export function serializeInnerList(list: InnerList): string {
  return `(${list.items.map(serializeItem).join(' ')})${serializeParams(list.params)}`
}

export function serializeMember(member: Member): string {
  return member.kind === 'inner' ? serializeInnerList(member) : serializeItem(member)
}

export function decodeBase64(b64: string): Uint8Array {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export function encodeBase64(bytes: Uint8Array): string {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s)
}
