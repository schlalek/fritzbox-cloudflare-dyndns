import type { ConsolaInstance, ConsolaReporter, LogObject } from 'consola/core'
import { createConsola } from 'consola/core'

const MAX_CAUSE_DEPTH = 4

export interface UpdateLogSummary {
  requestId?: string
  endpoint: 'fritz-dyndns' | 'nic-update'
  zone: string
  fqdns: string[]
  families: string[]
  actions: string[]
  status: string
  httpStatus: number
  durationMs: number
}

function formatError(error: Error, depth: number): string {
  const header = error.message
    ? `${error.name}: ${error.message}`
    : error.name
  const stack = error.stack?.replace(/^\n+|\s+$/g, '')
  let body: string
  if (stack) {
    body = stack.includes(header)
      ? stack
      : `${header}\n${stack}`
  }
  else {
    body = header
  }
  if (error.cause !== undefined && depth < MAX_CAUSE_DEPTH) {
    return `${body}\nCaused by: ${formatLogArg(error.cause, depth + 1)}`
  }
  return body
}

function formatLogArg(arg: unknown, depth = 0): string {
  if (arg instanceof Error) {
    return formatError(arg, depth)
  }
  if (typeof arg === 'string') {
    return arg
  }
  try {
    return JSON.stringify(arg) ?? String(arg)
  }
  catch {
    return String(arg)
  }
}

function writeConsole(type: LogObject['type'], line: string): void {
  switch (type) {
    case 'fatal':
    case 'error':
      console.error(line)
      break
    case 'warn':
      console.warn(line)
      break
    case 'info':
      console.info(line)
      break
    case 'debug':
    case 'trace':
      console.debug(line)
      break
    default:
      console.log(line)
      break
  }
}

const plainConsoleReporter: ConsolaReporter = {
  log(logObj) {
    let parts: string[]
    if (logObj.args.length > 0) {
      parts = logObj.args.map(arg => formatLogArg(arg))
    }
    else if (logObj.message !== undefined) {
      parts = [
        formatLogArg(logObj.message),
      ]
    }
    else {
      parts = []
    }
    if (parts.length === 0) {
      return
    }
    const prefix = logObj.tag
      ? `[${logObj.tag}] `
      : ''
    writeConsole(logObj.type, `${prefix}${parts.join(' ')}`)
  },
}

export function logUpdateSummary(
  logger: Pick<ConsolaInstance, 'info'>,
  summary: UpdateLogSummary,
): void {
  logger.info(JSON.stringify({
    event: 'dyndns_update_processed',
    ...summary,
  }))
}

export default function () {
  return {
    logger: createConsola({
      level: 3,
      reporters: [plainConsoleReporter],
    }),
  }
}
