# Optional managed-token mode with SHA-256 per-domain tokens

By default the service stays stateless and forwards the caller-supplied Cloudflare API
token as described in [ADR 0003](./0003-token-never-leaves-the-request.md). That preserves
zero-config one-click deploys and public multi-tenant Instances.

For self-hosted Instances managing the operator's own domains, Cloudflare API tokens can
only be scoped down to a full zone rather than a single DNS record. A leaked `?token=`
query parameter therefore grants write access to every record in that zone (`MX`, `TXT`,
`_acme-challenge`, and others). Optional managed-token mode solves this by keeping the
real Cloudflare API token on the server and giving each router a record-bound update token.

## Decisions

- **Opt-in runtime secrets, not a runtime config file**: Cloudflare Workers has no
  runtime filesystem. Reading `NUXT_CLOUDFLARE_API_TOKEN` and `NUXT_DOMAIN_TOKENS` via
  Nitro's `useRuntimeConfig(event)` works identically on Workers Secrets, Vercel encrypted
  environment variables, and Node, and allows adding domains or rotating tokens without
  rebuilding or committing secrets to Git.
- **SHA-256 hashes only**: `NUXT_DOMAIN_TOKENS` maps normalized FQDNs to one or more
  `sha256:<64-hex>` strings. Plaintext update tokens are rejected so a leaked domain map
  cannot be used directly against the endpoint. Arrays per FQDN allow zero-downtime token
  rotation, and assigning the same hash to multiple FQDNs supports a router updating
  several records in one request.
- **No wildcards**: Keys are validated against a strict FQDN pattern and normalized with
  `normalizeZone`. Rejecting wildcards (such as `*.example.com`) keeps authorization
  strictly record-level.
- **Fail closed on misconfiguration**: If only one of the two variables is set, or if
  `NUXT_DOMAIN_TOKENS` is invalid JSON, empty, duplicated after normalization, or contains
  a non-`sha256:` entry, `getDynDnsConfig` throws a sanitized error without echoing raw
  values. The endpoint returns `503` (`/api/fritz-dyndns`) or `911` (`/nic/update`) and
  never falls back to passthrough mode.
- **Constant-time verification without short-circuiting**: `server/utils/domainAuth.ts`
  hashes the incoming token once with Web Crypto `SHA-256` and compares every configured
  32-byte digest using a constant-time XOR loop (`constantTimeEqual`), collecting every
  matching FQDN before deciding whether to throw `AuthenticationError` (`401` / `badauth`).
- **Authorize before upstream calls**: Both `performUpdate` and `performDynDns2Update`
  enforce `authorizedFqdns` before any Cloudflare zone/record lookup or KV cache lookup.
  Unauthorized records return `403` (`/api/fritz-dyndns`) or `!yours` (`/nic/update`).
- **Dual-secret log redaction**: `server/utils/redactToken.ts` accepts an array of
  secrets so both the caller's per-domain token and the server's Cloudflare API token are
  scrubbed from logged errors alongside the existing regex patterns.
