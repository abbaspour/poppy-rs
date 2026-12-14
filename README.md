# @abbaspour/poppy-rs

Resource-server middleware for the Poppy Personal Agent Protocol 1.0. It does the checks a Company API owes every Personal Agent request (§5.3), so your handlers don't have to:

- `Poppy-Version` is compatible with what you serve (§3.4), and `Poppy-Extensions` is parsed.
- The `Poppy-Session` JWT verifies:
  - `typ` and ES256, plus the delegation in `poppy_dlg` (ES256 or PS384, at most 24 hours)
  - `kid` is the delegated key's thumbprint
  - `aud`, `htm`, `htu` and the `iat` window
- The agent's client metadata and `jwks_uri` are fetched safely: HTTPS, public hosts, no redirects, size and time limits. They are cached by `Cache-Control` within bounds, with a cooldown and stale-if-error.
- **Signed out or signed in.** Without an access token, `ath` must be absent. With one, `ath` must be its SHA-256, and the token must have been issued to the same `client_id` as `iss`.
- **Agent policy:** a block list, checked before anything is fetched, and an allow list or callback.
- **Optional:** a `jti` replay check, a Session lookup (ended Sessions, `agent_id` continuity), and Web Bot Auth operator signatures.

It uses only Web APIs, so it runs on Cloudflare Workers, Node 22+, Deno and Bun. The Hono adapter doesn't depend on Hono. The design follows [jose](https://github.com/panva/jose), its only dependency.

It doesn't validate the access token. Mount it **before** your JWT middleware, which still has to accept the token.

## Install

```sh
npx jsr add @abbaspour/poppy-rs      # Node
deno add jsr:@abbaspour/poppy-rs     # Deno
```

## Hono

```ts
import { Hono } from 'hono'
import { createAgentResolver } from '@abbaspour/poppy-rs'
import {
  type PoppyVariables,
  poppy,
  requirePoppySession,
  requireSignedIn,
} from '@abbaspour/poppy-rs/hono'

type AppEnv = { Bindings: { AUTH_ISSUER: string; ORIGIN: string }; Variables: PoppyVariables }

const agents = createAgentResolver() // module scope: one cache per isolate or process
const app = new Hono<AppEnv>()

app.use(
  '/api/*',
  poppy<AppEnv>((c) => ({
    audience: c.env.AUTH_ISSUER, // the Company identifier (§3.2), compared exactly
    agents,
    publicUrl: c.env.ORIGIN, // htu is compared with this origin, not the Host header
    policy: { block: ['https://spam.example/agent.json'] },
  })),
)
app.use('/api/*', jwtMiddleware()) // yours: validates the bearer token

app.get('/api/products', (c) => c.json(list())) // anyone; c.var.poppy may be null
app.post('/api/cart', requirePoppySession(), (c) => addToCart(c.var.poppy!))
app.get('/api/orders', requireSignedIn({ challenge: 'Bearer scope="orders:read"' }), (c) =>
  orders(c),
)
```

A request without `Poppy-Session` passes through with `c.var.poppy = null`. A request whose header fails a check gets HTTP 400 with `{"error":"invalid_session" | "session_ended" | "version_unsupported", "error_description": …}` and `cache-control: no-store`, as §7 says. It never gets `WWW-Authenticate`, so OAuth clients keep their token. Use `onError` to change the response. One example is answering 503 when `error.transient` says the agent's server was down.

## Without a framework

```ts
import { createAgentResolver, errorResponse, verifyPoppyRequest } from '@abbaspour/poppy-rs'

const agents = createAgentResolver()

const result = await verifyPoppyRequest(request, { audience: 'https://auth.shop.example/', agents })
switch (result.state) {
  case 'absent':
    /* an ordinary request */ break
  case 'rejected':
    return errorResponse(result.error)
  case 'verified': {
    const { clientId, userId, sessionId, agentId, mode, agent, delegation } = result.session
    // mode: 'signed-out' | 'signed-in'
  }
}
```

`mode: 'decode'` only decodes the header and checks its shape, with no fetching and no crypto. The result is `state: 'decoded'` with `verified: false`. Use it for logging, or behind a gateway that has already verified the request. Never use it to attribute a request.

## Options

| Option                         | Default                |                                                                              |
| ------------------------------ | ---------------------- | ---------------------------------------------------------------------------- |
| `audience`                     | required               | Company identifier(s) `aud` must equal                                       |
| `agents`                       | required               | from `createAgentResolver()`                                                 |
| `mode`                         | `'verify'`             | or `'decode'`                                                                |
| `publicUrl`                    | `request.url`          | origin (optionally with a stripped path prefix), or a function               |
| `iatWindow` / `clockTolerance` | `60` / `30` s          | `iat` may be up to 90 s old and 30 s in the future                           |
| `versions`                     | `['1.0']`              | versions served; any compatible `Poppy-Version` is accepted                  |
| `policy.block`                 | none                   | `client_id` list or `(clientId) => boolean`; checked first, unverified       |
| `policy.allow`                 | accept all             | list or `(agent) => boolean`; gets verified metadata and the operator result |
| `accessToken.clientIdOf`       | JWT `client_id ?? azp` | return the token's client, or `null` to skip the comparison                  |
| `replay`                       | off                    | `(key, ttl) => Promise<boolean>`, true for a replay                          |
| `sessions`                     | off                    | `(session) => Promise<{ ended?, agentId? } \| null>`                         |
| `webBotAuth`                   | off                    | see below                                                                    |

### The resolver

```ts
createAgentResolver({
  timeoutDuration: 5_000, // ms
  cooldownDuration: 30_000, // between refetches for an unknown kid; failures count
  cacheMaxAge: { min: 60_000, max: 3_600_000, default: 300_000 },
  staleIfError: 86_400_000, // only after network, timeout, 5xx or 429
  maxResponseSize: 102_400,
  delegationCacheSize: 1000, // verified delegations, by SHA-256 of the delegation
  allowInsecure: false, // dev: http://localhost
  [customFetch]: fetchImpl, // tests, proxies, address checks
  [agentCache]: store, // shared copies: KV, Redis…
})
```

On Workers, `@abbaspour/poppy-rs/cloudflare` provides `kvAgentCache(env.CACHE)` and a best-effort `kvReplay(env.CACHE)`.

### Web Bot Auth

```ts
webBotAuth: {
  required: false,              // true: no valid operator signature means invalid_session
  directories: ['https://operator.example'],
  algorithms: ['ed25519', 'ecdsa-p256-sha256'],
  maxAge: 300,
}
```

The signature must have `tag="web-bot-auth"`, `created`, `expires` and a `keyid` equal to the key's JWK thumbprint. It must cover `@authority` and `signature-agent`. When the headers are present it must also cover `poppy-session` and `authorization` (§5.3). Keys come from `Signature-Agent`'s `/.well-known/http-message-signatures-directory`, and both the String and the Dictionary form are supported. The result is in `session.operator` and is passed to `policy.allow`. It authenticates the operator, not the `client_id`. `@abbaspour/poppy-rs/wba` exports `verifyWebBotAuth` for routes that don't use Poppy.

## Testing your API

```ts
import { createAgentResolver, customFetch } from '@abbaspour/poppy-rs'
import {
  createTestAgent,
  delegate,
  fakeAccessToken,
  poppyRequest,
} from '@abbaspour/poppy-rs/testing'

const agent = await createTestAgent() // CIMD + jwks_uri, served by agent.fetch
const agents = createAgentResolver({ [customFetch]: agent.fetch })
const key = await delegate(agent) // or delegate(agent, { exp: past })
const req = await poppyRequest(key, {
  method: 'GET',
  url: 'https://shop.example/api/orders',
  accessToken: fakeAccessToken({ client_id: agent.clientId }),
})
```

`createTestOperator()` and `signWebBotAuth()` do the same for Web Bot Auth.

## Development

```sh
npm run typecheck     # src (DOM lib, isolatedDeclarations) and test-d (Workers types, Hono assignability)
npm test              # vitest on Node
npm run test:workerd  # the same tests inside workerd
npm run jsr:dry-run
```
