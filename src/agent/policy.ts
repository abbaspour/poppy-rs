/**
 * Deciding which Personal Agents a resource accepts (Poppy 1.0 §4.1: "A Company decides which
 * Personal Agents it accepts"). A refused agent gets `invalid_session`.
 *
 * @example
 *
 * ```ts
 * import { byDomainSuffix } from '@abbaspour/poppy-rs'
 *
 * const policy = {
 *   // checked before anything is fetched, on the unverified `iss`
 *   block: ['https://spam.example/agent.json'],
 *   // checked after the Session JWT verifies
 *   allow: async (agent) => byDomainSuffix(['agent.example'])(agent) || (await isApproved(agent.clientId)),
 * }
 * ```
 *
 * @module
 */
import type { ClientMetadata } from './resolver.js'
import type { OperatorSignature } from '../wba/types.js'

/** A list of exact `client_id` values. */
export type AgentList = readonly string[] | ReadonlySet<string>

/** What an allow callback gets: an agent whose Session JWT and delegation verified. */
export interface VerifiedAgent {
  clientId: string
  metadata: ClientMetadata
  /** The Web Bot Auth result, when `webBotAuth` is on. */
  operator?: OperatorSignature
}

/**
 * Refuses agents before anything is fetched. Gets the `iss` claim, which isn't verified yet: that's
 * safe for refusing, never for accepting.
 */
export type BlockCallback = (clientId: string, request: Request) => boolean | Promise<boolean>

/** Accepts or refuses an agent whose Session verified. */
export type AllowCallback = (agent: VerifiedAgent, request: Request) => boolean | Promise<boolean>

/** Which agents to accept. Without `allow`, every agent that verifies and isn't blocked is accepted. */
export interface AgentPolicy {
  /** Agents to refuse: a list of `client_id`s, or a callback that returns true to refuse. */
  block?: AgentList | BlockCallback
  /** Agents to accept: a list of `client_id`s, or a callback that returns true to accept. */
  allow?: AgentList | AllowCallback
}

function inList(list: AgentList, clientId: string): boolean {
  return Array.isArray(list) ? list.includes(clientId) : (list as ReadonlySet<string>).has(clientId)
}

/** @internal */
export async function isBlocked(
  policy: AgentPolicy | undefined,
  clientId: string,
  request: Request,
): Promise<boolean> {
  const block = policy?.block
  if (!block) return false
  return typeof block === 'function'
    ? (await block(clientId, request)) === true
    : inList(block, clientId)
}

/** @internal */
export async function isAllowed(
  policy: AgentPolicy | undefined,
  agent: VerifiedAgent,
  request: Request,
): Promise<boolean> {
  const allow = policy?.allow
  if (!allow) return true
  return typeof allow === 'function'
    ? (await allow(agent, request)) === true
    : inList(allow, agent.clientId)
}

/** @internal */
export function validatePolicy(policy: unknown): void {
  if (policy === undefined) return
  if (typeof policy !== 'object' || policy === null)
    throw new TypeError('"policy" must be an object')
  for (const k of ['block', 'allow'] as const) {
    const v = (policy as Record<string, unknown>)[k]
    if (v !== undefined && typeof v !== 'function' && !Array.isArray(v) && !(v instanceof Set)) {
      throw new TypeError(`"policy.${k}" must be an array, a Set or a function`)
    }
  }
}

function hostOf(subject: string | { clientId: string }): URL | undefined {
  try {
    return new URL(typeof subject === 'string' ? subject : subject.clientId)
  } catch {
    return undefined
  }
}

/**
 * Matches agents whose `client_id` is on one of these origins, such as `https://agent.example`.
 *
 * > [!NOTE]\
 * > A shared origin alone doesn't make two client IDs the same client (§5.3). Use this only for
 * > operators you trust with every client ID on their origin.
 */
export function byOrigin(
  origins: readonly string[],
): (subject: string | { clientId: string }) => boolean {
  const set = new Set(origins.map((o) => new URL(o).origin))
  return (subject) => {
    const url = hostOf(subject)
    return url !== undefined && set.has(url.origin)
  }
}

/**
 * Matches agents whose `client_id` host is one of these domains or a subdomain of one, such as
 * `agent.example`. The same note as {@link byOrigin} applies.
 */
export function byDomainSuffix(
  domains: readonly string[],
): (subject: string | { clientId: string }) => boolean {
  const list = domains.map((d) => d.toLowerCase().replace(/^\.+/, ''))
  return (subject) => {
    const url = hostOf(subject)
    if (!url || url.protocol !== 'https:') return false
    const host = url.hostname.toLowerCase()
    return list.some((d) => host === d || host.endsWith(`.${d}`))
  }
}
