import type { DynDnsConfig } from '~~/server/utils/dyndnsConfig'
import { AuthenticationError } from '~~/server/utils/dyndnsErrors'
import { INVALID_UPDATE_TOKEN_MESSAGE } from '~~/shared/dyndnsMessages'

export interface ResolvedRequestAuth {
  cloudflareApiToken: string
  secretsToRedact: string[]
  authorizedFqdns: ReadonlySet<string> | null
}

export async function sha256Bytes(value: string): Promise<Uint8Array> {
  const encoded = new TextEncoder().encode(value)
  const digest = await crypto.subtle.digest('SHA-256', encoded)
  return new Uint8Array(digest)
}

export function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return bytes
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false
  }
  let diff = 0
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i]! ^ b[i]!
  }
  return diff === 0
}

export async function resolveRequestAuth(
  callerToken: string,
  config: DynDnsConfig,
): Promise<ResolvedRequestAuth> {
  if (!config.managedAuth) {
    return {
      cloudflareApiToken: callerToken,
      secretsToRedact: [callerToken],
      authorizedFqdns: null,
    }
  }

  const incomingDigest = await sha256Bytes(callerToken)
  const matchedFqdns = new Set<string>()

  for (const [fqdn, hashes] of config.managedAuth.domainTokens) {
    for (const hash of hashes) {
      if (constantTimeEqual(incomingDigest, hexToBytes(hash))) {
        matchedFqdns.add(fqdn)
      }
    }
  }

  if (matchedFqdns.size === 0) {
    throw new AuthenticationError(INVALID_UPDATE_TOKEN_MESSAGE)
  }

  return {
    cloudflareApiToken: config.managedAuth.cloudflareApiToken,
    secretsToRedact: [callerToken, config.managedAuth.cloudflareApiToken],
    authorizedFqdns: matchedFqdns,
  }
}
