import { request } from './api.ts'

export type AuthState = 'setup_required' | 'login_required' | 'authenticated'

export interface AuthStatusResponse {
  state: AuthState
  apple_enabled: boolean
  apple_login_available: boolean
}

export interface AppleStatus {
  configured: boolean
  enabled: boolean
  linked: boolean
  login_available: boolean
  passkey_count: number
  email_hint?: string | null
  success_count: number
  failure_count: number
  last_error_class?: string | null
}

export interface PasskeySummary {
  id: string
  label: string
  created_at_ms: number
  last_used_at_ms?: number | null
}

export interface SessionSummary {
  id_prefix: string
  device_label: string
  user_agent_hint?: string | null
  created_at_ms: number
  last_seen_at_ms: number
  expires_at_ms: number
  current: boolean
}

export interface ApiKeySummary {
  id: string
  label: string
  scopes: string[]
  created_at_ms: number
  last_used_at_ms?: number | null
  expires_at_ms?: number | null
  revoked_at_ms?: number | null
}

export interface IssuedApiKey {
  id: string
  label: string
  scopes: string[]
  token: string
  expires_at_ms?: number | null
}

export type ClientType =
  | 'interactive_cli'
  | 'automation'
  | 'local_mcp'
  | 'native_ios'
  | 'native_macos'
  | 'web_pwa'
  | 'other'

export interface ClientMetadata {
  installation_id?: string | null
  installation_nickname?: string | null
  credential_nickname?: string | null
  client_app?: string | null
  client_version?: string | null
  framework_version?: string | null
  platform?: string | null
  arch?: string | null
  client_type?: ClientType | null
  auth_method?: string | null
  idle_timeout_secs?: number | null
  initial_source_ip?: string | null
  latest_source_ip?: string | null
  source_ip_updated_at_ms?: number | null
  privacy_mode?: string | null
}

export interface CliSummary {
  id: string
  device_label: string
  scopes: string[]
  created_at_ms: number
  last_used_at_ms?: number | null
  expires_at_ms?: number | null
  revoked_at_ms?: number | null
  installation_id?: string | null
  installation_nickname?: string | null
  credential_nickname?: string | null
  client_app?: string | null
  client_version?: string | null
  framework_version?: string | null
  platform?: string | null
  arch?: string | null
  client_type?: ClientType | null
  auth_method?: string | null
  idle_timeout_secs?: number | null
  initial_source_ip?: string | null
  latest_source_ip?: string | null
  source_ip_updated_at_ms?: number | null
  privacy_mode?: string | null
}

export interface WhoamiResponse {
  actor_kind: string
  credential_id?: string | null
  label?: string | null
  owner: boolean
  scopes: string[]
}

export interface PendingDeviceInfo {
  device_label: string
  scopes: string[]
  expires_at_ms: number
  metadata?: ClientMetadata | null
}

export interface AuditEvent {
  id: number
  ts_ms: number
  actor_kind: string
  actor_id?: string | null
  action: string
  target?: string | null
  outcome: string
  request_id?: string | null
}

export const authApi = {
  status: (signal?: AbortSignal) =>
    request<AuthStatusResponse>('GET', '/v1/auth/status', undefined, signal),
  appleStatus: (signal?: AbortSignal) =>
    request<AppleStatus>('GET', '/v1/auth/apple/status', undefined, signal),
  appleUnlink: () => request<undefined>('POST', '/v1/auth/apple/unlink', {}),
  passkeys: (signal?: AbortSignal) =>
    request<PasskeySummary[]>('GET', '/v1/auth/passkeys', undefined, signal),
  renamePasskey: (id: string, label: string) =>
    request<undefined>('PATCH', `/v1/auth/passkeys/${encodeURIComponent(id)}`, {
      label,
    }),
  revokePasskey: (id: string) =>
    request<undefined>('DELETE', `/v1/auth/passkeys/${encodeURIComponent(id)}`),
  sessions: (signal?: AbortSignal) =>
    request<SessionSummary[]>('GET', '/v1/auth/sessions', undefined, signal),
  revokeSession: (prefix: string) =>
    request<undefined>(
      'DELETE',
      `/v1/auth/sessions/${encodeURIComponent(prefix)}`,
    ),
  apiKeys: (signal?: AbortSignal) =>
    request<ApiKeySummary[]>('GET', '/v1/auth/api-keys', undefined, signal),
  createApiKey: (
    label: string,
    scopes: string[],
    freshAuthProof?: string,
    expiresAtMs?: number,
  ) =>
    request<IssuedApiKey>('POST', '/v1/auth/api-keys', {
      label,
      scopes,
      ...(freshAuthProof ? { fresh_auth_proof: freshAuthProof } : {}),
      ...(expiresAtMs !== undefined ? { expires_at_ms: expiresAtMs } : {}),
    }),
  rotateApiKey: (id: string, freshAuthProof?: string) =>
    request<IssuedApiKey>(
      'POST',
      `/v1/auth/api-keys/${encodeURIComponent(id)}/rotate`,
      freshAuthProof ? { fresh_auth_proof: freshAuthProof } : {},
    ),
  revokeApiKey: (id: string) =>
    request<undefined>('DELETE', `/v1/auth/api-keys/${encodeURIComponent(id)}`),
  whoami: (signal?: AbortSignal) =>
    request<WhoamiResponse>('GET', '/v1/auth/whoami', undefined, signal),
  cliList: (signal?: AbortSignal) =>
    request<CliSummary[]>('GET', '/v1/auth/cli', undefined, signal),
  getCli: (id: string, signal?: AbortSignal) =>
    request<CliSummary>(
      'GET',
      `/v1/auth/cli/${encodeURIComponent(id)}`,
      undefined,
      signal,
    ),
  renameCli: (
    id: string,
    payload: {
      installation_nickname?: string
      credential_nickname?: string
    },
  ) =>
    request<CliSummary>(
      'PATCH',
      `/v1/auth/cli/${encodeURIComponent(id)}`,
      payload,
    ),
  revokeCli: (id: string) =>
    request<undefined>('DELETE', `/v1/auth/cli/${encodeURIComponent(id)}`),
  revokeInstallation: (installationId: string) =>
    request<{ installation_id: string; revoked_count: number }>(
      'DELETE',
      `/v1/auth/installations/${encodeURIComponent(installationId)}`,
    ),
  lookupDevice: (userCode: string) =>
    request<PendingDeviceInfo>(
      'GET',
      `/v1/auth/device/lookup?user_code=${encodeURIComponent(userCode)}`,
    ),
  approveDevice: (
    userCode: string,
    options?: {
      granted_scopes?: string[]
      expires_at_ms?: number
      idle_timeout_secs?: number
      fresh_auth_proof?: string
    },
  ) =>
    request<{ cli_id: string }>('POST', '/v1/auth/device/approve', {
      user_code: userCode,
      ...options,
    }),
  denyDevice: (userCode: string) =>
    request<undefined>('POST', '/v1/auth/device/deny', {
      user_code: userCode,
    }),
  lookupPkce: (code: string) =>
    request<PendingDeviceInfo>(
      'GET',
      `/v1/auth/pkce/lookup?code=${encodeURIComponent(code)}`,
    ),
  approvePkce: (
    code: string,
    options?: {
      granted_scopes?: string[]
      expires_at_ms?: number
      idle_timeout_secs?: number
      fresh_auth_proof?: string
    },
  ) =>
    request<{ cli_id: string; redirect_uri?: string; state?: string }>(
      'POST',
      '/v1/auth/pkce/approve',
      { code, ...options },
    ),
  denyPkce: (code: string) =>
    request<undefined>('POST', '/v1/auth/pkce/deny', { code }),
  revokeAllCli: () =>
    request<{ revoked_count: number }>('DELETE', '/v1/auth/cli'),
  clearCliMetadata: (id: string) =>
    request<undefined>(
      'DELETE',
      `/v1/auth/cli/${encodeURIComponent(id)}/metadata`,
    ),
  audit: (limit = 30, signal?: AbortSignal) =>
    request<AuditEvent[]>(
      'GET',
      `/v1/auth/audit?limit=${String(limit)}`,
      undefined,
      signal,
    ),
  logout: () => request<undefined>('POST', '/v1/auth/logout', {}),
}
