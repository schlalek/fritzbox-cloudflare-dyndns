import { afterEach, describe, expect, it, vi } from 'vitest'
import pkg from '~~/package.json'
import { getDynDnsConfig, isDocsEnabled } from '~~/server/utils/dyndnsConfig'

function stubConfig(overrides: Record<string, unknown>) {
  vi.stubGlobal('useRuntimeConfig', () => ({
    ...overrides,
    public: { version: pkg.version },
  }))
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('getDynDnsConfig', () => {
  it('falls back to safe defaults when server runtimeConfig keys are absent', () => {
    stubConfig({})

    expect(getDynDnsConfig()).toStrictEqual({
      allowedZones: [],
      createMissingRecords: false,
      defaultTtl: 1,
      defaultProxied: false,
      zoneCacheTtl: 300,
      recordCacheTtl: 60,
      cfTimeoutMs: 10_000,
      cfMaxRetries: 2,
      docsEnabled: true,
      managedAuth: null,
    })
  })

  it('parses comma-separated and array allowedZones, booleans, and integers from strings', () => {
    stubConfig({
      allowedZones: ' Example.COM., sub.example.org , ',
      createMissingRecords: 'true',
      defaultTtl: '300',
      defaultProxied: 'false',
      zoneCacheTtl: '0',
      recordCacheTtl: '120',
      cfTimeoutMs: '5000',
      cfMaxRetries: '4',
      docsEnabled: '0',
    })

    expect(getDynDnsConfig()).toStrictEqual({
      allowedZones: ['example.com', 'sub.example.org'],
      createMissingRecords: true,
      defaultTtl: 300,
      defaultProxied: false,
      zoneCacheTtl: 0,
      recordCacheTtl: 120,
      cfTimeoutMs: 5000,
      cfMaxRetries: 4,
      docsEnabled: false,
      managedAuth: null,
    })

    stubConfig({
      allowedZones: ['One.COM.', 123, ''],
      createMissingRecords: '1',
      defaultProxied: 'invalid',
    })
    expect(getDynDnsConfig().allowedZones).toStrictEqual(['one.com'])
    expect(getDynDnsConfig().createMissingRecords).toBe(true)
    expect(getDynDnsConfig().defaultProxied).toBe(false)

    stubConfig({ allowedZones: 42, docsEnabled: 'false' })
    expect(getDynDnsConfig().allowedZones).toStrictEqual([])
    expect(getDynDnsConfig().docsEnabled).toBe(false)
  })

  it('passes the optional H3Event through to useRuntimeConfig', () => {
    const useRuntimeConfigMock = vi.fn(() => ({
      public: { version: pkg.version },
    }))
    vi.stubGlobal('useRuntimeConfig', useRuntimeConfigMock)
    const fakeEvent = { context: {} } as never

    getDynDnsConfig(fakeEvent)

    expect(useRuntimeConfigMock).toHaveBeenCalledExactlyOnceWith(fakeEvent)
  })

  it('rejects invalid TTL, cache TTL, timeout, and retry bounds', () => {
    stubConfig({ defaultTtl: 30 })
    expect(() => getDynDnsConfig()).toThrow('defaultTtl')

    stubConfig({ defaultTtl: 86_401 })
    expect(() => getDynDnsConfig()).toThrow('defaultTtl')

    stubConfig({ zoneCacheTtl: -1 })
    expect(() => getDynDnsConfig()).toThrow('zoneCacheTtl')

    stubConfig({ recordCacheTtl: -1 })
    expect(() => getDynDnsConfig()).toThrow('recordCacheTtl')

    stubConfig({ cfTimeoutMs: 0 })
    expect(() => getDynDnsConfig()).toThrow('cfTimeoutMs')

    stubConfig({ cfMaxRetries: -1 })
    expect(() => getDynDnsConfig()).toThrow('cfMaxRetries')
  })

  it('parses valid managed-token JSON strings and objects with normalized FQDNs and hashes', () => {
    const hashA = 'a'.repeat(64)
    const hashB = 'B'.repeat(64)

    stubConfig({
      cloudflareApiToken: '  cf-server-secret  ',
      domainTokens: JSON.stringify({
        'HOME.Example.COM.': `  sha256:${hashA}  `,
        'nas.example.com': [`sha256:${hashA}`, `SHA256:${hashB}`, `sha256:${hashA.toUpperCase()}`],
      }),
    })

    const fromString = getDynDnsConfig()
    expect(fromString.managedAuth?.cloudflareApiToken).toBe('cf-server-secret')
    expect([
      ...fromString.managedAuth!.domainTokens.entries(),
    ]).toStrictEqual([
      [
        'home.example.com',
        [hashA],
      ],
      [
        'nas.example.com',
        [
          hashA,
          hashB.toLowerCase(),
        ],
      ],
    ])

    stubConfig({
      cloudflareApiToken: 'cf-server-secret',
      domainTokens: {
        'router.example.org': `sha256:${hashB}`,
      },
    })

    const fromObject = getDynDnsConfig()
    expect([
      ...fromObject.managedAuth!.domainTokens.entries(),
    ]).toStrictEqual([
      [
        'router.example.org',
        [
          hashB.toLowerCase(),
        ],
      ],
    ])
  })

  it('treats non-string cloudflareApiToken and blank/nullish domainTokens as passthrough mode', () => {
    stubConfig({ cloudflareApiToken: 123, domainTokens: '   ' })
    expect(getDynDnsConfig().managedAuth).toBeNull()

    stubConfig({ cloudflareApiToken: '', domainTokens: null })
    expect(getDynDnsConfig().managedAuth).toBeNull()
  })

  it('fails closed on half-configured or invalid managed-token settings without leaking secrets', () => {
    const hash = 'c'.repeat(64)
    const rawSecret = 'super-plaintext-update-token-12345'

    stubConfig({ cloudflareApiToken: 'cf-only-token', domainTokens: '' })
    expect(() => getDynDnsConfig()).toThrow('domainTokens must be configured')

    stubConfig({
      cloudflareApiToken: '',
      domainTokens: JSON.stringify({ 'home.example.com': `sha256:${hash}` }),
    })
    expect(() => getDynDnsConfig()).toThrow('cloudflareApiToken must be configured')

    stubConfig({ cloudflareApiToken: 'cf-secret', domainTokens: `{bad-${rawSecret}` })
    expect(() => getDynDnsConfig()).toThrow('valid JSON')
    try {
      getDynDnsConfig()
    }
    catch (error) {
      expect((error as Error).message).not.toContain(rawSecret)
    }

    stubConfig({ cloudflareApiToken: 'cf-secret', domainTokens: '[]' })
    expect(() => getDynDnsConfig()).toThrow('JSON object')

    stubConfig({ cloudflareApiToken: 'cf-secret', domainTokens: 'null' })
    expect(() => getDynDnsConfig()).toThrow('JSON object')

    stubConfig({ cloudflareApiToken: 'cf-secret', domainTokens: '{}' })
    expect(() => getDynDnsConfig()).toThrow('at least one domain entry')

    stubConfig({
      cloudflareApiToken: 'cf-secret',
      domainTokens: JSON.stringify({ '*.example.com': `sha256:${hash}` }),
    })
    expect(() => getDynDnsConfig()).toThrow('invalid domain name')

    stubConfig({
      cloudflareApiToken: 'cf-secret',
      domainTokens: JSON.stringify({
        'Home.Example.com': `sha256:${hash}`,
        'home.example.com.': `sha256:${hash}`,
      }),
    })
    expect(() => getDynDnsConfig()).toThrow('duplicate domain')

    stubConfig({
      cloudflareApiToken: 'cf-secret',
      domainTokens: JSON.stringify({ 'home.example.com': 42 }),
    })
    expect(() => getDynDnsConfig()).toThrow('sha256 hash or array')

    stubConfig({
      cloudflareApiToken: 'cf-secret',
      domainTokens: JSON.stringify({ 'home.example.com': [] }),
    })
    expect(() => getDynDnsConfig()).toThrow('at least one sha256 hash')

    stubConfig({
      cloudflareApiToken: 'cf-secret',
      domainTokens: JSON.stringify({
        'home.example.com': [42],
      }),
    })
    expect(() => getDynDnsConfig()).toThrow('sha256:<64-hex>')

    stubConfig({
      cloudflareApiToken: 'cf-secret',
      domainTokens: JSON.stringify({ 'home.example.com': rawSecret }),
    })
    try {
      getDynDnsConfig()
      throw new Error('expected plaintext token to be rejected')
    }
    catch (error) {
      expect((error as Error).message).toContain('sha256:<64-hex>')
      expect((error as Error).message).not.toContain(rawSecret)
    }

    stubConfig({
      cloudflareApiToken: 'cf-secret',
      domainTokens: JSON.stringify({ 'home.example.com': 'sha256:abcd' }),
    })
    expect(() => getDynDnsConfig()).toThrow('sha256:<64-hex>')
  })
})

describe('isDocsEnabled', () => {
  it('defaults to true when docsEnabled is absent', () => {
    stubConfig({})
    expect(isDocsEnabled()).toBe(true)
  })

  it('parses boolean and string values and falls back to true on invalid input', () => {
    stubConfig({ docsEnabled: false })
    expect(isDocsEnabled()).toBe(false)

    stubConfig({ docsEnabled: 'false' })
    expect(isDocsEnabled()).toBe(false)

    stubConfig({ docsEnabled: '0' })
    expect(isDocsEnabled()).toBe(false)

    stubConfig({ docsEnabled: true })
    expect(isDocsEnabled()).toBe(true)

    stubConfig({ docsEnabled: 'true' })
    expect(isDocsEnabled()).toBe(true)

    stubConfig({ docsEnabled: '1' })
    expect(isDocsEnabled()).toBe(true)

    stubConfig({ docsEnabled: 'invalid' })
    expect(isDocsEnabled()).toBe(true)
  })

  it('passes the optional H3Event through to useRuntimeConfig', () => {
    const useRuntimeConfigMock = vi.fn(() => ({
      docsEnabled: false,
      public: { version: pkg.version },
    }))
    vi.stubGlobal('useRuntimeConfig', useRuntimeConfigMock)
    const fakeEvent = { context: {} } as never

    expect(isDocsEnabled(fakeEvent)).toBe(false)
    expect(useRuntimeConfigMock).toHaveBeenCalledExactlyOnceWith(fakeEvent)
  })

  it('does not throw when managed-token config or numeric bounds are invalid', () => {
    stubConfig({
      docsEnabled: true,
      cloudflareApiToken: 'cf-only-token',
      domainTokens: '',
      defaultTtl: 0,
    })
    expect(isDocsEnabled()).toBe(true)

    stubConfig({
      docsEnabled: false,
      cloudflareApiToken: 'cf-secret',
      domainTokens: '{invalid-json',
      defaultTtl: 0,
    })
    expect(isDocsEnabled()).toBe(false)
  })
})
