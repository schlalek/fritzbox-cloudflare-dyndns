import type { DynDnsConfig } from '~~/server/utils/dyndnsConfig'
import { describe, expect, it } from 'vitest'
import {
  constantTimeEqual,
  hexToBytes,
  resolveRequestAuth,
  sha256Bytes,
} from '~~/server/utils/domainAuth'
import { AuthenticationError } from '~~/server/utils/dyndnsErrors'
import { INVALID_UPDATE_TOKEN_MESSAGE } from '~~/shared/dyndnsMessages'

async function sha256Hex(value: string): Promise<string> {
  const bytes = await sha256Bytes(value)
  return [...bytes].map(b => b.toString(16).padStart(2, '0')).join('')
}

function makeConfig(managedAuth: DynDnsConfig['managedAuth']): DynDnsConfig {
  return {
    allowedZones: [],
    createMissingRecords: false,
    defaultTtl: 1,
    defaultProxied: false,
    zoneCacheTtl: 300,
    recordCacheTtl: 60,
    cfTimeoutMs: 10_000,
    cfMaxRetries: 2,
    docsEnabled: true,
    managedAuth,
  }
}

describe('domainAuth', () => {
  it('computes SHA-256 digests and converts hex strings to bytes', async () => {
    expect(await sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
    expect([
      ...hexToBytes('000a10ff'),
    ]).toStrictEqual([0, 10, 16, 255])
  })

  it('compares byte arrays in constant time including length mismatch', () => {
    expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3]))).toBe(true)
    expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]))).toBe(false)
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3]))).toBe(false)
  })

  it('passes the caller token through when managedAuth is disabled', async () => {
    const auth = await resolveRequestAuth('caller-cf-token', makeConfig(null))

    expect(auth).toStrictEqual({
      cloudflareApiToken: 'caller-cf-token',
      secretsToRedact: ['caller-cf-token'],
      authorizedFqdns: null,
    })
  })

  it('authorizes single, multi-FQDN, and rotated SHA-256 tokens in managed mode', async () => {
    const sharedToken = 'shared-router-token-1234'
    const oldToken = 'old-nas-token-1234'
    const newToken = 'new-nas-token-5678'
    const sharedHash = await sha256Hex(sharedToken)
    const oldHash = await sha256Hex(oldToken)
    const newHash = await sha256Hex(newToken)

    const config = makeConfig({
      cloudflareApiToken: 'server-cf-token-9999',
      domainTokens: new Map([
        [
          'home.example.com',
          [sharedHash],
        ],
        [
          'nas.example.com',
          [sharedHash, oldHash, newHash],
        ],
        [
          'vpn.example.com',
          [oldHash],
        ],
      ]),
    })

    const sharedAuth = await resolveRequestAuth(sharedToken, config)
    expect(sharedAuth.cloudflareApiToken).toBe('server-cf-token-9999')
    expect(sharedAuth.secretsToRedact).toStrictEqual([sharedToken, 'server-cf-token-9999'])
    expect([...sharedAuth.authorizedFqdns!]).toStrictEqual(['home.example.com', 'nas.example.com'])

    const rotatedAuth = await resolveRequestAuth(newToken, config)
    expect([...rotatedAuth.authorizedFqdns!]).toStrictEqual(['nas.example.com'])
  })

  it('rejects unknown tokens in managed mode with AuthenticationError', async () => {
    const knownHash = await sha256Hex('known-token-1234')
    const config = makeConfig({
      cloudflareApiToken: 'server-cf-token-9999',
      domainTokens: new Map([
        [
          'home.example.com',
          [knownHash],
        ],
      ]),
    })

    await expect(resolveRequestAuth('wrong-token-1234', config))
      .rejects
      .toThrow(new AuthenticationError(INVALID_UPDATE_TOKEN_MESSAGE))
  })
})
