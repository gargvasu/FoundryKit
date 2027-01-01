// Reusable JSON API client extracted and generalized from DayPlan
// (94deebbcaaaf79d67d512f35be256eb49cdb6151: web/src/lib/api.ts).

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly requestId?: string

  constructor(
    status: number,
    code: string,
    message: string,
    requestId?: string,
  ) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.requestId = requestId
  }

  /** The server could not confirm whether a remote write succeeded. */
  get outcomeUnknown(): boolean {
    return this.code === 'outcome_unknown'
  }
}

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

let unauthorizedHandler: (() => void) | null = null

/** Registers the callback fired when a non-auth API call returns 401. */
export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler
}

interface ErrorBody {
  error?: { code?: unknown; message?: unknown; request_id?: unknown }
}

function fallbackMessage(status: number): string {
  if (status === 401) return 'Your session has expired. Please sign in again.'
  if (status === 429) return 'Too many requests. Please wait a moment.'
  if (status >= 500) return 'The server had a problem. Please try again.'
  return 'The request failed.'
}

async function toApiError(res: Response): Promise<ApiError> {
  let code = 'unknown'
  let message = fallbackMessage(res.status)
  let requestId: string | undefined
  try {
    const body = (await res.json()) as ErrorBody | null
    const err = body?.error
    if (typeof err?.code === 'string') code = err.code
    if (typeof err?.message === 'string' && err.message !== '') {
      message = err.message
    }
    if (typeof err?.request_id === 'string') requestId = err.request_id
  } catch {
    // Non-JSON error body: keep fallback message.
  }
  return new ApiError(res.status, code, message, requestId)
}

export async function request<T>(
  method: Method,
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  let res: Response
  try {
    res = await fetch(`/api${path}`, {
      method,
      headers,
      credentials: 'same-origin',
      cache: 'no-store',
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    })
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') throw e
    throw new ApiError(
      0,
      'network',
      "Can't reach the server. Check your connection and try again.",
    )
  }
  if (res.ok) {
    const text = await res.text()
    return (text === '' ? undefined : JSON.parse(text)) as T
  }
  const error = await toApiError(res)
  if (
    error.status === 401 &&
    !path.startsWith('/auth/') &&
    !path.startsWith('/v1/auth/')
  ) {
    unauthorizedHandler?.()
  }
  throw error
}

export function isAbort(e: unknown): boolean {
  return e instanceof DOMException && e.name === 'AbortError'
}
