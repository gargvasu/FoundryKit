import { useCallback, useEffect, useState, type SyntheticEvent } from 'react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { AuthLayout } from '@/features/auth/AuthLayout'
import { reauthenticateWithPasskey } from '@/features/auth/passkeys'
import { authApi, type PendingDeviceInfo } from '@/lib/authApi'

function normalizeUserCode(raw: string): string {
  return raw.trim().toUpperCase()
}

function describeScope(scope: string): { label: string; isWrite: boolean } {
  const isWrite =
    scope.endsWith(':write') ||
    scope.endsWith(':admin') ||
    scope.endsWith(':delete')
  return { label: scope, isWrite }
}

const LIFETIME_OPTIONS = [
  { label: '7 days', secs: 7 * 86_400 },
  { label: '30 days', secs: 30 * 86_400 },
  { label: '90 days (default)', secs: 90 * 86_400 },
  { label: '365 days', secs: 365 * 86_400 },
]

const IDLE_OPTIONS = [
  { label: '7 days', secs: 7 * 86_400 },
  { label: '30 days (default)', secs: 30 * 86_400 },
  { label: '90 days', secs: 90 * 86_400 },
  { label: 'Disabled', secs: 0 },
]

type PageState =
  | { kind: 'idle' }
  | { kind: 'loading' }
  | { kind: 'review'; code: string; info: PendingDeviceInfo }
  | { kind: 'submitting'; code: string; info: PendingDeviceInfo }
  | { kind: 'approved'; code: string; cliId: string }
  | { kind: 'denied'; code: string }
  | { kind: 'error'; message: string }

export function DeviceAuthPage({
  appName,
  mode = 'device',
}: {
  appName: string
  mode?: 'device' | 'pkce'
}) {
  const isPkce = mode === 'pkce'
  const queryParam = isPkce ? 'code' : 'user_code'
  const [codeInput, setCodeInput] = useState(() => {
    const params = new URLSearchParams(window.location.search)
    const raw = params.get(queryParam) ?? ''
    return isPkce ? raw.trim() : normalizeUserCode(raw)
  })
  const [state, setState] = useState<PageState>({ kind: 'idle' })
  const [selectedScopes, setSelectedScopes] = useState<string[]>([])
  const [lifetimeSecs, setLifetimeSecs] = useState(90 * 86_400)
  const [idleSecs, setIdleSecs] = useState(30 * 86_400)

  const lookup = useCallback(
    async (raw: string) => {
      const code = isPkce ? raw.trim() : normalizeUserCode(raw)
      if (!code) {
        setState({
          kind: 'error',
          message: isPkce
            ? 'Missing PKCE authorization code.'
            : 'Enter the device code shown in your CLI.',
        })
        return
      }
      setState({ kind: 'loading' })
      try {
        const info = isPkce
          ? await authApi.lookupPkce(code)
          : await authApi.lookupDevice(code)
        setSelectedScopes(info.scopes)
        setState({ kind: 'review', code, info })
      } catch (err) {
        const msg =
          err instanceof Error && err.message
            ? err.message
            : 'Authorization code not found, invalid, or expired.'
        setState({ kind: 'error', message: msg })
      }
    },
    [isPkce],
  )

  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const raw = params.get(queryParam) ?? ''
    const initial = isPkce ? raw.trim() : normalizeUserCode(raw)
    if (!initial) return
    let cancelled = false
    const req = isPkce
      ? authApi.lookupPkce(initial)
      : authApi.lookupDevice(initial)
    req
      .then((info) => {
        if (cancelled) return
        setSelectedScopes(info.scopes)
        setState({ kind: 'review', code: initial, info })
      })
      .catch((err: unknown) => {
        if (cancelled) return
        const msg =
          err instanceof Error && err.message
            ? err.message
            : 'Authorization code not found, invalid, or expired.'
        setState({ kind: 'error', message: msg })
      })
    return () => {
      cancelled = true
    }
  }, [isPkce, queryParam])

  function onLookupSubmit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault()
    void lookup(codeInput)
  }

  function toggleScope(scope: string) {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    )
  }

  async function onApprove() {
    if (state.kind !== 'review') return
    const { code, info } = state
    if (info.scopes.length > 0 && selectedScopes.length === 0) {
      setState({
        kind: 'error',
        message: 'Select at least one permission before approving.',
      })
      return
    }
    setState({ kind: 'submitting', code, info })
    try {
      const expiresAtMs = Date.now() + lifetimeSecs * 1000
      const idleTimeoutSecs = idleSecs > 0 ? idleSecs : undefined
      const grantedScopes = selectedScopes.slice().sort()
      const proof = await reauthenticateWithPasskey({
        request_kind: isPkce ? 'pkce' : 'device',
        request_id: code,
        granted_scopes: grantedScopes,
        expires_at_ms: expiresAtMs,
        idle_timeout_secs: idleTimeoutSecs,
      })
      if (isPkce) {
        const res = await authApi.approvePkce(code, {
          granted_scopes: grantedScopes,
          expires_at_ms: expiresAtMs,
          idle_timeout_secs: idleTimeoutSecs,
          fresh_auth_proof: proof,
        })
        if (res.redirect_uri && res.state) {
          const target = `${res.redirect_uri}?code=${encodeURIComponent(code)}&state=${encodeURIComponent(res.state)}`
          window.location.assign(target)
          return
        }
        setState({ kind: 'approved', code, cliId: res.cli_id })
      } else {
        const res = await authApi.approveDevice(code, {
          granted_scopes: grantedScopes,
          expires_at_ms: expiresAtMs,
          idle_timeout_secs: idleTimeoutSecs,
          fresh_auth_proof: proof,
        })
        setState({ kind: 'approved', code, cliId: res.cli_id })
      }
    } catch (err) {
      const msg =
        err instanceof Error && err.message
          ? err.message
          : 'Could not approve request. Passkey verification is required.'
      setState({ kind: 'error', message: msg })
    }
  }

  async function onDeny() {
    if (state.kind !== 'review') return
    const { code, info } = state
    setState({ kind: 'submitting', code, info })
    try {
      if (isPkce) {
        await authApi.denyPkce(code)
      } else {
        await authApi.denyDevice(code)
      }
      setState({ kind: 'denied', code })
    } catch (err) {
      const msg =
        err instanceof Error && err.message
          ? err.message
          : 'Could not deny authorization request.'
      setState({ kind: 'error', message: msg })
    }
  }

  const activeInfo =
    state.kind === 'review' || state.kind === 'submitting' ? state.info : null

  return (
    <AuthLayout
      title={`Authorize ${appName} Device`}
      subtitle="Verify the code, permissions, and lifetime before approving with your passkey."
    >
      {state.kind === 'approved' && (
        <section
          className="bg-surface space-y-4 rounded-2xl border p-5 text-center"
          role="status"
        >
          <p className="text-base font-semibold">Device approved</p>
          <p className="text-sm text-muted-foreground">
            Code <span className="font-mono">{state.code}</span> has been
            authorized. You can close this tab and return to your terminal.
          </p>
          <a
            href="/"
            className="inline-block text-sm font-medium text-tint underline"
          >
            Back to {appName}
          </a>
        </section>
      )}

      {state.kind === 'denied' && (
        <section
          className="bg-surface space-y-4 rounded-2xl border p-5 text-center"
          role="status"
        >
          <p className="text-base font-semibold">Authorization denied</p>
          <p className="text-sm text-muted-foreground">
            Code <span className="font-mono">{state.code}</span> was denied. No
            credential was issued.
          </p>
          <a
            href="/"
            className="inline-block text-sm font-medium text-tint underline"
          >
            Back to {appName}
          </a>
        </section>
      )}

      {state.kind !== 'approved' && state.kind !== 'denied' && (
        <section className="bg-surface space-y-4 rounded-2xl border p-5">
          {!isPkce && (
            <form onSubmit={onLookupSubmit} className="space-y-3">
              <label
                htmlFor="device-user-code"
                className="block text-sm font-medium"
              >
                Device code
              </label>
              <div className="flex gap-2">
                <Input
                  id="device-user-code"
                  name="user_code"
                  value={codeInput}
                  onChange={(e) => {
                    setCodeInput(normalizeUserCode(e.target.value))
                  }}
                  placeholder="ABCD-EFGH"
                  autoComplete="off"
                  spellCheck={false}
                  className="font-mono tracking-wider uppercase"
                />
                <Button
                  type="submit"
                  disabled={
                    state.kind === 'loading' || state.kind === 'submitting'
                  }
                >
                  {state.kind === 'loading' ? 'Checking…' : 'Review'}
                </Button>
              </div>
            </form>
          )}

          {state.kind === 'error' && (
            <p
              className="border-danger/40 bg-danger/10 text-danger rounded-xl border p-3 text-sm"
              role="alert"
            >
              {state.message}
            </p>
          )}

          {activeInfo && (
            <div className="space-y-4 border-t pt-4">
              <p className="text-xs text-muted-foreground">
                Client-reported metadata (unverified descriptive information):
              </p>
              <dl className="space-y-1.5 text-sm">
                <div className="flex justify-between gap-4">
                  <dt className="text-muted-foreground">Device</dt>
                  <dd className="text-right font-medium">
                    {activeInfo.metadata?.credential_nickname ??
                      activeInfo.device_label}
                  </dd>
                </div>
                {activeInfo.metadata?.installation_nickname && (
                  <div className="flex justify-between gap-4">
                    <dt className="text-muted-foreground">Installation</dt>
                    <dd className="text-right">
                      {activeInfo.metadata.installation_nickname}
                    </dd>
                  </div>
                )}
                {activeInfo.metadata?.client_app && (
                  <div className="flex justify-between gap-4">
                    <dt className="text-muted-foreground">Client</dt>
                    <dd className="text-right">
                      {activeInfo.metadata.client_app}
                      {activeInfo.metadata.client_version
                        ? ` ${activeInfo.metadata.client_version}`
                        : ''}
                    </dd>
                  </div>
                )}
                {activeInfo.metadata?.platform && (
                  <div className="flex justify-between gap-4">
                    <dt className="text-muted-foreground">Platform</dt>
                    <dd className="text-right">
                      {activeInfo.metadata.platform}
                      {activeInfo.metadata.arch
                        ? ` (${activeInfo.metadata.arch})`
                        : ''}
                    </dd>
                  </div>
                )}
                <div className="flex justify-between gap-4">
                  <dt className="text-muted-foreground">Request expires</dt>
                  <dd className="text-right">
                    {new Date(activeInfo.expires_at_ms).toLocaleTimeString()}
                  </dd>
                </div>
              </dl>

              <div>
                <p className="mb-2 text-sm font-medium">
                  Requested permissions (uncheck to reduce)
                </p>
                {activeInfo.scopes.length === 0 ? (
                  <p className="text-sm text-muted-foreground">
                    No scopes requested.
                  </p>
                ) : (
                  <ul className="space-y-1.5">
                    {activeInfo.scopes.map((scope) => {
                      const d = describeScope(scope)
                      const checked = selectedScopes.includes(scope)
                      return (
                        <li key={scope}>
                          <label className="flex cursor-pointer items-center gap-2 text-sm">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => {
                                toggleScope(scope)
                              }}
                            />
                            <span
                              className={`rounded-full px-2.5 py-0.5 font-mono text-xs ${
                                d.isWrite
                                  ? 'border-danger/40 bg-danger/10 text-danger border'
                                  : 'border bg-muted text-foreground'
                              }`}
                            >
                              {d.label}
                            </span>
                          </label>
                        </li>
                      )
                    })}
                  </ul>
                )}
              </div>

              <div className="grid grid-cols-2 gap-3 text-sm">
                <label className="space-y-1">
                  <span className="text-muted-foreground">Lifetime</span>
                  <select
                    value={lifetimeSecs}
                    onChange={(e) => {
                      setLifetimeSecs(Number(e.target.value))
                    }}
                    className="w-full rounded-lg border bg-background px-2 py-1.5"
                  >
                    {LIFETIME_OPTIONS.map((o) => (
                      <option key={o.secs} value={o.secs}>
                        {o.label}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-muted-foreground">Idle timeout</span>
                  <select
                    value={idleSecs}
                    onChange={(e) => {
                      setIdleSecs(Number(e.target.value))
                    }}
                    className="w-full rounded-lg border bg-background px-2 py-1.5"
                  >
                    {IDLE_OPTIONS.map((o) => (
                      <option key={o.secs} value={o.secs}>
                        {o.label}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <p className="text-xs text-muted-foreground">
                Fresh passkey verification is required to approve new
                credentials. (Apple Sign-In cannot guarantee fresh verification
                for credential issuance.)
              </p>

              <div className="flex gap-2 pt-1">
                <Button
                  type="button"
                  onClick={() => {
                    void onApprove()
                  }}
                  disabled={state.kind === 'submitting'}
                  className="flex-1"
                >
                  {state.kind === 'submitting' ? 'Approving…' : 'Approve'}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    void onDeny()
                  }}
                  disabled={state.kind === 'submitting'}
                  className="flex-1"
                >
                  Deny
                </Button>
              </div>
            </div>
          )}
        </section>
      )}
    </AuthLayout>
  )
}
