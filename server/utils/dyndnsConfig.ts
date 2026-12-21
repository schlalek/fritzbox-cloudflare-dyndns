import type { H3Event } from 'h3'
import { normalizeZone } from '~~/server/utils/normalizeRecords'

export interface ManagedAuthConfig {
  cloudflareApiToken: string
  domainTokens: ReadonlyMap<string, readonly string[]>
}

export interface DynDnsConfig {
  allowedZones: string[]
  createMissingRecords: boolean
  defaultTtl: number
  defaultProxied: boolean
  zoneCacheTtl: number
  recordCacheTtl: number
  cfTimeoutMs: number
  cfMaxRetries: number
  docsEnabled: boolean
  managedAuth: ManagedAuthConfig | null
}

const DEFAULT_CONFIG: DynDnsConfig = {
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
}

const FQDN_PATTERN = /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?(?:\.[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?)*$/
const SHA256_TOKEN_PATTERN = /^sha256:([\da-f]{64})$/i

function parseManagedAuth(rawApiToken: unknown, rawDomainTokens: unknown): ManagedAuthConfig | null {
  const apiToken = typeof rawApiToken === 'string'
    ? rawApiToken.trim()
    : ''
  const hasDomainTokens = rawDomainTokens !== undefined
    && rawDomainTokens !== null
    && (typeof rawDomainTokens !== 'string' || rawDomainTokens.trim() !== '')

  if (!apiToken && !hasDomainTokens) {
    return null
  }
  if (apiToken && !hasDomainTokens) {
    throw new Error('domainTokens must be configured when cloudflareApiToken is set.')
  }
  if (!apiToken && hasDomainTokens) {
    throw new Error('cloudflareApiToken must be configured when domainTokens is set.')
  }

  let parsed: unknown = rawDomainTokens
  if (typeof rawDomainTokens === 'string') {
    try {
      parsed = JSON.parse(rawDomainTokens)
    }
    catch {
      throw new Error('domainTokens must be valid JSON.')
    }
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('domainTokens must be a JSON object mapping FQDNs to sha256 hashes.')
  }

  const map = new Map<string, readonly string[]>()
  for (const [rawKey, rawValue] of Object.entries(parsed)) {
    const fqdn = normalizeZone(rawKey)
    if (!FQDN_PATTERN.test(fqdn)) {
      throw new Error('domainTokens contains an invalid domain name.')
    }
    if (map.has(fqdn)) {
      throw new Error(`domainTokens contains duplicate domain "${fqdn}".`)
    }

    let entries: unknown[]
    if (typeof rawValue === 'string') {
      entries = [rawValue]
    }
    else if (Array.isArray(rawValue)) {
      entries = rawValue
    }
    else {
      throw new Error(`domainTokens entry for "${fqdn}" must be a sha256 hash or array of sha256 hashes.`)
    }

    if (entries.length === 0) {
      throw new Error(`domainTokens entry for "${fqdn}" must contain at least one sha256 hash.`)
    }

    const hashes = new Set<string>()
    for (const entry of entries) {
      if (typeof entry !== 'string') {
        throw new TypeError(`domainTokens entry for "${fqdn}" must use "sha256:<64-hex>" hashes.`)
      }
      const match = SHA256_TOKEN_PATTERN.exec(entry.trim())
      if (!match) {
        throw new Error(`domainTokens entry for "${fqdn}" must use "sha256:<64-hex>" hashes.`)
      }
      hashes.add(match[1]!.toLowerCase())
    }

    map.set(fqdn, [...hashes])
  }

  if (map.size === 0) {
    throw new Error('domainTokens must contain at least one domain entry.')
  }

  return {
    cloudflareApiToken: apiToken,
    domainTokens: map,
  }
}

function parseAllowedZones(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    return raw
      .filter((entry): entry is string => typeof entry === 'string')
      .map(normalizeZone)
      .filter(Boolean)
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (!trimmed) {
      return []
    }
    return trimmed
      .split(',')
      .map(normalizeZone)
      .filter(Boolean)
  }
  return []
}

function parseBoolean(raw: unknown, fallback: boolean): boolean {
  if (typeof raw === 'boolean') {
    return raw
  }
  if (typeof raw === 'string') {
    const normalized = raw.trim().toLowerCase()
    if (normalized === 'true' || normalized === '1') {
      return true
    }
    if (normalized === 'false' || normalized === '0') {
      return false
    }
  }
  return fallback
}

function parseInteger(raw: unknown, fallback: number): number {
  if (typeof raw === 'number' && Number.isInteger(raw)) {
    return raw
  }
  if (typeof raw === 'string' && /^-?\d+$/.test(raw.trim())) {
    return Number.parseInt(raw.trim(), 10)
  }
  return fallback
}

function readRuntimeConfig(event?: H3Event): Record<string, unknown> {
  return (event
    ? useRuntimeConfig(event)
    : useRuntimeConfig()) as Record<string, unknown>
}

export function isDocsEnabled(event?: H3Event): boolean {
  const runtimeConfig = readRuntimeConfig(event)
  return parseBoolean(runtimeConfig.docsEnabled, DEFAULT_CONFIG.docsEnabled)
}

export function getDynDnsConfig(event?: H3Event): DynDnsConfig {
  const runtimeConfig = readRuntimeConfig(event)

  const defaultTtl = parseInteger(runtimeConfig.defaultTtl, DEFAULT_CONFIG.defaultTtl)
  if (defaultTtl !== 1 && (defaultTtl < 60 || defaultTtl > 86_400)) {
    throw new Error('defaultTtl must be 1 (automatic) or between 60 and 86400.')
  }

  const zoneCacheTtl = parseInteger(runtimeConfig.zoneCacheTtl, DEFAULT_CONFIG.zoneCacheTtl)
  const recordCacheTtl = parseInteger(runtimeConfig.recordCacheTtl, DEFAULT_CONFIG.recordCacheTtl)
  const cfTimeoutMs = parseInteger(runtimeConfig.cfTimeoutMs, DEFAULT_CONFIG.cfTimeoutMs)
  const cfMaxRetries = parseInteger(runtimeConfig.cfMaxRetries, DEFAULT_CONFIG.cfMaxRetries)

  if (zoneCacheTtl < 0) {
    throw new Error('zoneCacheTtl must be >= 0.')
  }
  if (recordCacheTtl < 0) {
    throw new Error('recordCacheTtl must be >= 0.')
  }
  if (cfTimeoutMs <= 0) {
    throw new Error('cfTimeoutMs must be > 0.')
  }
  if (cfMaxRetries < 0) {
    throw new Error('cfMaxRetries must be >= 0.')
  }

  return {
    allowedZones: parseAllowedZones(runtimeConfig.allowedZones),
    createMissingRecords: parseBoolean(runtimeConfig.createMissingRecords, DEFAULT_CONFIG.createMissingRecords),
    defaultTtl,
    defaultProxied: parseBoolean(runtimeConfig.defaultProxied, DEFAULT_CONFIG.defaultProxied),
    zoneCacheTtl,
    recordCacheTtl,
    cfTimeoutMs,
    cfMaxRetries,
    docsEnabled: parseBoolean(runtimeConfig.docsEnabled, DEFAULT_CONFIG.docsEnabled),
    managedAuth: parseManagedAuth(runtimeConfig.cloudflareApiToken, runtimeConfig.domainTokens),
  }
}
