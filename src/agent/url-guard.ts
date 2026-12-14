/**
 * Checks a URL a Personal Agent gave us before fetching it (Poppy 1.0 §3): HTTPS, a public host
 * name, the default port, and no credentials or fragment.
 *
 * > [!WARNING]\
 * > This checks the URL, not the address it resolves to. Runtimes such as Cloudflare Workers can't
 * > check the resolved address, and Workers already refuse private addresses. On Node, set a
 * > `customFetch` whose dispatcher checks the address it connects to (guides, "Fetching metadata
 * > safely").
 *
 * @module
 */
import { AgentMetadataError } from '../errors.js'

export interface UrlGuardOptions {
  /**
   * Local development only: also allow `http:` and `https:` to `localhost` and `127.0.0.1`, on any
   * port. Defaults to `false`.
   */
  allowInsecure?: boolean
}

// Names that resolve inside networks. Reserved TLDs that never resolve (.example, .test, .invalid) are
// harmless and are what tests use.
const INTERNAL_SUFFIX = /\.(local|localhost|internal|lan|home|corp|intranet|private|home\.arpa)$/

/**
 * Returns the parsed URL, or throws {@link errors.AgentMetadataError} if this library would refuse
 * to fetch it.
 */
export function assertFetchableUrl(raw: string, options?: UrlGuardOptions): URL {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    throw new AgentMetadataError(`not a URL: ${raw}`, { reason: 'invalid' })
  }
  if (url.username || url.password) {
    throw new AgentMetadataError(`URL has credentials: ${raw}`, { reason: 'invalid' })
  }
  if (url.hash || raw.includes('#')) {
    throw new AgentMetadataError(`URL has a fragment: ${raw}`, { reason: 'invalid' })
  }
  const host = url.hostname.toLowerCase()
  if (options?.allowInsecure) {
    const local = host === 'localhost' || host === '127.0.0.1' || host === '[::1]'
    if (url.protocol === 'https:' || (url.protocol === 'http:' && local)) return url
    throw new AgentMetadataError(`not an HTTPS URL: ${raw}`, { reason: 'invalid' })
  }
  if (url.protocol !== 'https:') {
    throw new AgentMetadataError(`not an HTTPS URL: ${raw}`, { reason: 'invalid' })
  }
  const isAddress =
    /^[\d.]+$/.test(host) || host.includes(':') || host.startsWith('[') || /^0x/i.test(host)
  const internal =
    !host.includes('.') || host.endsWith('.') || INTERNAL_SUFFIX.test(host) || host === 'localhost'
  if (isAddress || internal) {
    throw new AgentMetadataError(`refusing an address or internal host name: ${raw}`, {
      reason: 'invalid',
    })
  }
  if (url.port && url.port !== '443') {
    throw new AgentMetadataError(`refusing a non-default port: ${raw}`, { reason: 'invalid' })
  }
  return url
}

/**
 * Whether two URLs are on the same domain: the same host, or one a subdomain of the other. This is
 * how `jwks_uri` is checked against `client_id` (§4.1).
 */
export function isSameDomain(a: URL, b: URL): boolean {
  const x = a.hostname.toLowerCase()
  const y = b.hostname.toLowerCase()
  return x === y || x.endsWith(`.${y}`) || y.endsWith(`.${x}`)
}
