// Extracted and generalized from DayPlan (94deebb: web/src/features/auth/passkeys.ts).
import { request } from '@/lib/api'
import type { AuthState } from '@/lib/authApi'
import {
  prepareCreationOptions,
  prepareRequestOptions,
  serializeAuthentication,
  serializeRegistration,
  type CreationOptionsJSON,
  type RequestOptionsJSON,
} from '@/lib/webauthn'

export type PasskeyFailure = 'unsupported' | 'cancelled' | 'failed'

export class PasskeyError extends Error {
  readonly kind: PasskeyFailure

  constructor(kind: PasskeyFailure, message: string) {
    super(message)
    this.name = 'PasskeyError'
    this.kind = kind
  }
}

export function passkeysSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    'PublicKeyCredential' in window &&
    typeof navigator !== 'undefined' &&
    'credentials' in navigator &&
    typeof navigator.credentials.create === 'function'
  )
}

function ensureSupported(): void {
  if (!passkeysSupported()) {
    throw new PasskeyError(
      'unsupported',
      'This browser does not support passkeys. Use a current browser over HTTPS or Sign in with Apple.',
    )
  }
}

function mapDomError(e: unknown, registering: boolean): unknown {
  if (e instanceof DOMException) {
    if (e.name === 'NotAllowedError' || e.name === 'AbortError') {
      return new PasskeyError(
        'cancelled',
        'The passkey prompt was cancelled or timed out.',
      )
    }
    if (e.name === 'InvalidStateError' && registering) {
      return new PasskeyError(
        'failed',
        'A passkey for this app already exists on this device.',
      )
    }
    if (e.name === 'SecurityError') {
      return new PasskeyError(
        'failed',
        'Passkeys require an HTTPS origin matching the server configuration.',
      )
    }
    return new PasskeyError(
      'failed',
      e.message || 'The passkey operation failed.',
    )
  }
  return e
}

interface StartResponse<O> {
  token: string
  options: O
}

export async function registerPasskey(
  setupCode?: string,
  label?: string,
): Promise<AuthState> {
  ensureSupported()
  const body: Record<string, string> = {}
  if (setupCode !== undefined) body.setup_code = setupCode
  if (label !== undefined && label.trim() !== '') body.label = label.trim()
  const start = await request<StartResponse<CreationOptionsJSON>>(
    'POST',
    '/v1/auth/register/start',
    body,
  )
  let cred: Credential | null
  try {
    cred = await navigator.credentials.create({
      publicKey: prepareCreationOptions(start.options),
    })
  } catch (e) {
    throw mapDomError(e, true)
  }
  if (!(cred instanceof PublicKeyCredential)) {
    throw new PasskeyError('cancelled', 'No passkey was created.')
  }
  const res = await request<{ state: AuthState }>(
    'POST',
    '/v1/auth/register/finish',
    { token: start.token, credential: serializeRegistration(cred) },
  )
  return res.state
}

export async function signInWithPasskey(): Promise<AuthState> {
  ensureSupported()
  const start = await request<StartResponse<RequestOptionsJSON>>(
    'POST',
    '/v1/auth/login/start',
    {},
  )
  let cred: Credential | null
  try {
    cred = await navigator.credentials.get({
      publicKey: prepareRequestOptions(start.options),
    })
  } catch (e) {
    throw mapDomError(e, false)
  }
  if (!(cred instanceof PublicKeyCredential)) {
    throw new PasskeyError('cancelled', 'No passkey was selected.')
  }
  const res = await request<{ state: AuthState }>(
    'POST',
    '/v1/auth/login/finish',
    { token: start.token, credential: serializeAuthentication(cred) },
  )
  return res.state
}

export interface FreshAuthBinding {
  request_kind: 'device' | 'pkce' | 'api_key' | 'api_key_rotate'
  request_id: string
  granted_scopes: string[]
  expires_at_ms?: number
  idle_timeout_secs?: number
}

export async function reauthenticateWithPasskey(
  binding?: FreshAuthBinding,
): Promise<string | undefined> {
  ensureSupported()
  const start = await request<StartResponse<RequestOptionsJSON>>(
    'POST',
    '/v1/auth/reauth/start',
    {},
  )
  let cred: Credential | null
  try {
    cred = await navigator.credentials.get({
      publicKey: prepareRequestOptions(start.options),
    })
  } catch (e) {
    throw mapDomError(e, false)
  }
  if (!(cred instanceof PublicKeyCredential)) {
    throw new PasskeyError('cancelled', 'No passkey was selected.')
  }
  if (binding) {
    const res = await request<{ fresh_auth_proof: string }>(
      'POST',
      '/v1/auth/reauth/finish',
      {
        token: start.token,
        credential: serializeAuthentication(cred),
        binding,
      },
    )
    return res.fresh_auth_proof
  }
  await request<undefined>('POST', '/v1/auth/reauth/finish', {
    token: start.token,
    credential: serializeAuthentication(cred),
  })
  return undefined
}
