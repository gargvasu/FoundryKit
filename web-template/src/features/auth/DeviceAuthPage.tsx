import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { AuthLayout } from '@/features/auth/AuthLayout'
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

type PageState =
  | { kind: 'idle' }
  | { kind: 'loading' }
  | { kind: 'review'; code: string; info: PendingDeviceInfo }
  | { kind: 'submitting'; code: string; info: PendingDeviceInfo }
  | { kind: 'approved'; code: string; cliId: string }
  | { kind: 'denied'; code: string }
  | { kind: 'error'; message: string }

export function DeviceAuthPage({ appName }: { appName: string }) {
  const [codeInput, setCodeInput] = useState(() => {
    const params = new URLSearchParams(window.location.search)
    return normalizeUserCode(params.get('user_code') ?? '')
  })
  const [state, setState] = useState<PageState>({ kind: 'idle' })

  const lookup = useCallback(async (raw: string) => {
    const code = normalizeUserCode(raw)
    if (!code) {
      setState({ kind: 'error', message: 'Enter the device code shown in your CLI.' })
      return
    }
    setState({ kind: 'loading' })
    try {
      const info = await authApi.lookupDevice(code)
      setState({ kind: 'review', code, info })
    } catch (err) {
      const msg =
        err instanceof Error && err.message
          ? err.message
          : 'Device code not found, invalid, or expired.'
      setState({ kind: 'error', message: msg })
    }
  }, [])

  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const initial = normalizeUserCode(params.get('user_code') ?? '')
    if (initial) {
      void lookup(initial)
    }
  }, [lookup])

  function onLookupSubmit(e: FormEvent) {
    e.preventDefault()
    void lookup(codeInput)
  }

  async function onApprove() {
    if (state.kind !== 'review') return
    const { code, info } = state
    setState({ kind: 'submitting', code, info })
    try {
      const res = await authApi.approveDevice(code)
      setState({ kind: 'approved', code, cliId: res.cli_id })
    } catch (err) {
      const msg =
        err instanceof Error && err.message
          ? err.message
          : 'Could not approve device code. It may have expired.'
      setState({ kind: 'error', message: msg })
    }
  }

  async function onDeny() {
    if (state.kind !== 'review') return
    const { code, info } = state
    setState({ kind: 'submitting', code, info })
    try {
      await authApi.denyDevice(code)
      setState({ kind: 'denied', code })
    } catch (err) {
      const msg =
        err instanceof Error && err.message
          ? err.message
          : 'Could not deny device code.'
      setState({ kind: 'error', message: msg })
    }
  }

  const activeInfo =
    state.kind === 'review' || state.kind === 'submitting'
      ? state.info
      : null

  return (
    <AuthLayout
      title={`Authorize ${appName} Device`}
      subtitle="Verify the code and permissions before approving CLI access."
    >
      {state.kind === 'approved' && (
        <section
          className="space-y-4 rounded-2xl border bg-surface p-5 text-center"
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
          className="space-y-4 rounded-2xl border bg-surface p-5 text-center"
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
        <section className="space-y-4 rounded-2xl border bg-surface p-5">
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
                className="font-mono uppercase tracking-wider"
              />
              <Button
                type="submit"
                disabled={state.kind === 'loading' || state.kind === 'submitting'}
              >
                {state.kind === 'loading' ? 'Checking…' : 'Review'}
              </Button>
            </div>
          </form>

          {state.kind === 'error' && (
            <p
              className="rounded-xl border border-danger/40 bg-danger/10 p-3 text-sm text-danger"
              role="alert"
            >
              {state.message}
            </p>
          )}

          {activeInfo && (
            <div className="space-y-4 border-t pt-4">
              <dl className="space-y-1.5 text-sm">
                <div className="flex justify-between gap-4">
                  <dt className="text-muted-foreground">Device</dt>
                  <dd className="font-medium text-right">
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
                  <dt className="text-muted-foreground">Expires</dt>
                  <dd className="text-right">
                    {new Date(activeInfo.expires_at_ms).toLocaleTimeString()}
                  </dd>
                </div>
              </dl>

              <div>
                <p className="mb-2 text-sm font-medium">Requested permissions</p>
                {activeInfo.scopes.length === 0 ? (
                  <p className="text-sm text-muted-foreground">
                    No scopes requested.
                  </p>
                ) : (
                  <ul className="flex flex-wrap gap-2">
                    {activeInfo.scopes.map((scope) => {
                      const d = describeScope(scope)
                      return (
                        <li
                          key={scope}
                          className={`rounded-full px-2.5 py-0.5 font-mono text-xs ${
                            d.isWrite
                              ? 'border border-danger/40 bg-danger/10 text-danger'
                              : 'border bg-muted text-foreground'
                          }`}
                        >
                          {d.label}
                        </li>
                      )
                    })}
                  </ul>
                )}
              </div>

              <div className="flex gap-2 pt-2">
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
