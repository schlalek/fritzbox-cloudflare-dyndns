import { recordAnalyticsPoint } from '~~/server/utils/analytics'
import { createCloudflareService } from '~~/server/utils/cloudflareClient'
import { getCloudflareEnv } from '~~/server/utils/cloudflareEnv'
import { resolveRequestAuth } from '~~/server/utils/domainAuth'
import { createDynDnsCache } from '~~/server/utils/dyndnsCache'
import { getDynDnsConfig } from '~~/server/utils/dyndnsConfig'
import { AuthenticationError } from '~~/server/utils/dyndnsErrors'
import { performDynDns2Update } from '~~/server/utils/dyndnsService'
import { isValidIpv4, isValidIpv6 } from '~~/server/utils/ipv6'
import { checkRateLimit } from '~~/server/utils/rateLimiter'
import redactToken from '~~/server/utils/redactToken'
import { resolveClientIp, resolveToken } from '~~/server/utils/resolveToken'
import useLogger, { logUpdateSummary } from '~~/server/utils/useLogger'

function queryValues(raw: unknown): string[] {
  if (typeof raw === 'string') {
    return [raw]
  }
  if (Array.isArray(raw)) {
    return raw.filter((item): item is string => typeof item === 'string')
  }
  return []
}

function firstQueryValue(raw: unknown): string | undefined {
  const value = queryValues(raw)[0]?.trim()
  return value || undefined
}

export default defineEventHandler(async (event) => {
  const start = Date.now()
  const { logger } = useLogger()
  const env = getCloudflareEnv(event)
  const requestId = (event.context as { requestId?: string } | undefined)?.requestId

  setResponseHeader(event, 'Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0')
  setResponseHeader(event, 'Pragma', 'no-cache')
  setResponseHeader(event, 'Expires', '0')
  setResponseHeader(event, 'Content-Type', 'text/plain; charset=utf-8')

  const rateLimit = await checkRateLimit(env, resolveClientIp(event))
  if (!rateLimit.allowed) {
    if (rateLimit.retryAfterSeconds !== undefined) {
      setResponseHeader(event, 'Retry-After', rateLimit.retryAfterSeconds)
    }
    setResponseStatus(event, 429)
    return 'abuse'
  }

  const token = resolveToken(undefined, getRequestHeader(event, 'authorization'))
  if (!token) {
    setResponseStatus(event, 401)
    return 'badauth'
  }

  const query = getQuery(event)
  const hostnames = queryValues(query.hostname)
    .flatMap(value => value.split(','))
    .map(value => value.trim())
    .filter(Boolean)

  if (hostnames.length === 0) {
    setResponseStatus(event, 400)
    return 'nohost'
  }

  let myip = firstQueryValue(query.myip)
  let myipv6 = firstQueryValue(query.myipv6)

  if (!myip && !myipv6) {
    const clientIp = resolveClientIp(event)
    if (clientIp) {
      if (isValidIpv4(clientIp)) {
        myip = clientIp
      }
      else if (isValidIpv6(clientIp)) {
        myipv6 = clientIp
      }
    }
  }

  if (myip && !isValidIpv4(myip)) {
    setResponseStatus(event, 400)
    return 'notfqdn'
  }

  if (myipv6 && !isValidIpv6(myipv6)) {
    setResponseStatus(event, 400)
    return 'notfqdn'
  }

  let secretsToRedact: string[] = [token]

  try {
    const config = getDynDnsConfig(event)
    const auth = await resolveRequestAuth(token, config)
    secretsToRedact = auth.secretsToRedact
    const cache = createDynDnsCache(env.DYNDNS_CACHE, config)
    const cfService = createCloudflareService(auth.cloudflareApiToken, config, cache)
    const result = await performDynDns2Update(
      {
        hostnames,
        myip,
        myipv6,
        authorizedFqdns: auth.authorizedFqdns,
      },
      config,
      cfService,
    )
    const durationMs = Date.now() - start

    logUpdateSummary(logger, {
      requestId,
      endpoint: 'nic-update',
      zone: result.zones.join(','),
      fqdns: result.fqdns,
      families: result.families,
      actions: result.actions,
      status: result.status,
      httpStatus: 200,
      durationMs,
    })

    recordAnalyticsPoint(env, {
      endpoint: 'nic-update',
      zone: result.zones[0] ?? 'unknown',
      status: result.status,
      httpStatus: 200,
      durationMs,
    })

    setResponseStatus(event, 200)
    return result.lines.join('\n')
  }
  catch (error) {
    if (error instanceof AuthenticationError) {
      setResponseStatus(event, 401)
      return 'badauth'
    }
    logger.error(redactToken(error, secretsToRedact))
    setResponseStatus(event, 500)
    return '911'
  }
})
