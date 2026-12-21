const PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [/([?&]token=)[^&\s"'`]+/gi, '$1***'],
  [/(["']token["']\s*:\s*["'])[^"']*/gi, '$1***'],
  [/(bearer\s+)[^\s"',}\]]+/gi, '$1***'],
  [/(\bbasic\s+)[^\s"',}\]]+/gi, '$1***'],
]

const MAX_DEPTH = 6

const MIN_SECRET_LENGTH = 8

function toSecretList(secret?: string | readonly string[]): readonly string[] {
  if (secret === undefined) {
    return []
  }
  return typeof secret === 'string'
    ? [secret]
    : secret
}

function redactString(input: string, secrets: readonly string[]): string {
  let output = input

  for (const secret of secrets) {
    if (secret.length >= MIN_SECRET_LENGTH) {
      output = output.split(secret).join('***')
    }
  }

  for (const [pattern, replacement] of PATTERNS) {
    output = output.replace(pattern, replacement)
  }

  return output
}

function redactValue(value: unknown, secrets: readonly string[], depth: number): unknown {
  if (depth > MAX_DEPTH) {
    return value
  }

  if (typeof value === 'string') {
    return redactString(value, secrets)
  }

  if (value instanceof Error) {
    const clone = new Error(redactString(value.message, secrets))
    clone.name = value.name

    if (value.stack) {
      clone.stack = redactString(value.stack, secrets)
    }

    if (value.cause !== undefined) {
      clone.cause = redactValue(value.cause, secrets, depth + 1)
    }

    return clone
  }

  if (Array.isArray(value)) {
    return value.map(entry => redactValue(entry, secrets, depth + 1))
  }

  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([key, entry]) => [
        key,
        redactValue(entry, secrets, depth + 1),
      ]),
    )
  }

  return value
}

export default function redactToken(
  value: unknown,
  secret?: string | readonly string[],
  depth = 0,
): unknown {
  return redactValue(value, toSecretList(secret), depth)
}
