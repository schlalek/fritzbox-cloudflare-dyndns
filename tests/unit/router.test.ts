import { describe, expect, it, vi } from 'vitest'
import { router } from '~~/server/router'
import useLogger, { logUpdateSummary } from '~~/server/utils/useLogger'

describe('router', () => {
  it('exposes exactly the two API procedures', () => {
    expect(Object.keys(router)).toStrictEqual(['api'])
    expect(Object.keys(router.api).sort()).toStrictEqual(['fritzDynDnsRoute', 'healthCheck'])
  })

  it('declares the documented routes', () => {
    const dyndns = (router.api.fritzDynDnsRoute as never as { '~orpc': { route: Record<string, unknown> } })['~orpc'].route
    const health = (router.api.healthCheck as never as { '~orpc': { route: Record<string, unknown> } })['~orpc'].route

    expect(dyndns.path).toBe('/fritz-dyndns')
    expect(dyndns.method).toBe('GET')
    expect(health.path).toBe('/health-check')
    expect(health.method).toBe('GET')
  })

  it('maps its error codes to the documented statuses', () => {
    const errorMap = (router.api.fritzDynDnsRoute as never as {
      '~orpc': { errorMap: Record<string, { status: number }> }
    })['~orpc'].errorMap

    expect(errorMap.BAD_REQUEST?.status).toBe(400)
    expect(errorMap.UNAUTHORIZED?.status).toBe(401)
    expect(errorMap.FORBIDDEN?.status).toBe(403)
    expect(errorMap.NOT_FOUND?.status).toBe(404)
    expect(errorMap.TOO_MANY_REQUESTS?.status).toBe(429)
    expect(errorMap.INTERNAL_SERVER_ERROR?.status).toBe(503)
    expect(errorMap.GATEWAY_TIMEOUT?.status).toBe(504)
  })
})

describe('useLogger', () => {
  it('returns a logger with the console methods', () => {
    const { logger } = useLogger()

    expect(typeof logger.error).toBe('function')
    expect(typeof logger.info).toBe('function')
  })

  it('creates a fresh instance per call', () => {
    expect(useLogger().logger).not.toBe(useLogger().logger)
  })

  it('serializes a structured JSON summary line via logUpdateSummary', () => {
    const info = vi.fn()
    const summary = {
      requestId: 'req-42',
      endpoint: 'fritz-dyndns' as const,
      zone: 'example.com',
      fqdns: ['home.example.com'],
      families: ['A'],
      actions: ['updated'],
      status: 'success',
      httpStatus: 200,
      durationMs: 12,
    }

    logUpdateSummary({ info }, summary)

    expect(info).toHaveBeenCalledOnce()
    expect(JSON.parse(info.mock.calls[0]?.[0] as string)).toStrictEqual({
      event: 'dyndns_update_processed',
      ...summary,
    })
  })

  it('logs Error instances cleanly without %c or CSS styling', () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const { logger } = useLogger()
      const err = new Error('domainTokens must be valid JSON.')
      logger.error(err)

      expect(errorSpy).toHaveBeenCalledOnce()
      const line = errorSpy.mock.calls[0]?.[0] as string
      expect(line).toContain('Error: domainTokens must be valid JSON.')
      expect(line).not.toContain('%c')
      expect(line).not.toContain('background:')
    }
    finally {
      errorSpy.mockRestore()
    }
  })

  it('preserves Error name, message, headerless stacks, missing stacks, and nested causes up to max depth', () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const { logger } = useLogger()

      const headerless = new TypeError('bad input')
      headerless.stack = '    at parseManagedAuth (index.js:13137:11)'
      logger.error(headerless)
      expect(errorSpy.mock.calls[0]?.[0]).toBe('TypeError: bad input\n    at parseManagedAuth (index.js:13137:11)')

      const emptyMsg = new Error('placeholder')
      emptyMsg.message = ''
      emptyMsg.stack = undefined
      logger.error(emptyMsg)
      expect(errorSpy.mock.calls[1]?.[0]).toBe('Error')

      let chain: Error = new Error('level-5')
      for (let i = 4; i >= 0; i -= 1) {
        chain = new Error(`level-${i}`, { cause: chain })
      }
      logger.error(chain)
      const chainedLine = errorSpy.mock.calls[2]?.[0] as string
      expect(chainedLine).toContain('Error: level-0')
      expect(chainedLine).toContain('Caused by: Error: level-1')
      expect(chainedLine).toContain('Caused by: Error: level-4')
      expect(chainedLine).not.toContain('level-5')
    }
    finally {
      errorSpy.mockRestore()
    }
  })

  it('emits pure JSON via console.info for logUpdateSummary with the real logger', () => {
    const infoSpy = vi.spyOn(console, 'info').mockImplementation(() => {})
    try {
      const { logger } = useLogger()
      const summary = {
        requestId: 'req-99',
        endpoint: 'nic-update' as const,
        zone: 'example.com',
        fqdns: ['home.example.com'],
        families: ['A'],
        actions: ['unchanged'],
        status: 'success',
        httpStatus: 200,
        durationMs: 7,
      }

      logUpdateSummary(logger, summary)

      expect(infoSpy).toHaveBeenCalledOnce()
      const line = infoSpy.mock.calls[0]?.[0] as string
      expect(line).not.toContain('%c')
      expect(JSON.parse(line)).toStrictEqual({
        event: 'dyndns_update_processed',
        ...summary,
      })
    }
    finally {
      infoSpy.mockRestore()
    }
  })

  it('routes warn, log, and debug levels and handles tags, objects, undefined, circular values, log objects, and empty calls', () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {})
    const debugSpy = vi.spyOn(console, 'debug').mockImplementation(() => {})
    try {
      const { logger } = useLogger()
      logger.level = 5

      logger.warn('careful')
      expect(warnSpy).toHaveBeenCalledWith('careful')

      logger.log('plain', { ok: true }, undefined)
      expect(logSpy).toHaveBeenCalledWith('plain {"ok":true} undefined')

      const circular: Record<string, unknown> = {}
      circular.self = circular
      logger.log(circular)
      expect(logSpy).toHaveBeenCalledWith('[object Object]')

      logger.debug('trace-detail')
      expect(debugSpy).toHaveBeenCalledWith('trace-detail')

      logger.withTag('dyndns').warn('tagged')
      expect(warnSpy).toHaveBeenCalledWith('[dyndns] tagged')

      logger.log({ message: 'from-message' })
      expect(logSpy).toHaveBeenCalledWith('from-message')

      const callsBefore = logSpy.mock.calls.length
      logger.log()
      expect(logSpy).toHaveBeenCalledTimes(callsBefore)
    }
    finally {
      warnSpy.mockRestore()
      logSpy.mockRestore()
      debugSpy.mockRestore()
    }
  })
})
