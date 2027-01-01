import {
  Activity,
  Fingerprint,
  KeyRound,
  LogOut,
  ShieldCheck,
  Terminal,
} from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { Input, Label } from '@/components/ui/input'
import { Segmented } from '@/components/ui/segmented'
import { Spinner } from '@/components/ui/spinner'
import {
  authApi,
  type ApiKeySummary,
  type AppleStatus,
  type AuditEvent,
  type CliSummary,
  type IssuedApiKey,
  type PasskeySummary,
  type PendingDeviceInfo,
  type SessionSummary,
} from '@/lib/authApi'
import { setThemePref, useThemePref, type ThemePref } from '@/lib/theme'
import {
  passkeysSupported,
  reauthenticateWithPasskey,
  registerPasskey,
} from '../auth/passkeys.ts'

const THEMES: { value: ThemePref; label: string }[] = [
  { value: 'system', label: 'System' },
  { value: 'light', label: 'Light' },
  { value: 'dark', label: 'Dark' },
]

export interface HealthSummaryProp {
  label: string
  healthy: boolean
  detail: string
}

function Card({
  title,
  icon,
  children,
}: {
  title: string
  icon?: ReactNode
  children: ReactNode
}) {
  return (
    <section className="flex flex-col gap-3 rounded-2xl border bg-card p-4">
      <h2 className="flex items-center gap-2 text-base font-semibold">
        {icon}
        {title}
      </h2>
      {children}
    </section>
  )
}

function fmtTime(ms?: number | null): string {
  if (!ms) return 'never'
  return new Date(ms).toLocaleString()
}

function currentTimeMs(): number {
  return Date.now()
}

/**
 * Reusable single-owner security, credentials, health, and audit management screen.
 * Application business settings remain separate in each generated app.
 */
export function SecuritySettings({
  appName = 'FoundryKit App',
  storageHealth,
  backupHealth,
  onSignedOut,
}: {
  appName?: string
  storageHealth?: HealthSummaryProp
  backupHealth?: HealthSummaryProp
  onSignedOut: () => void
}) {
  const theme = useThemePref()
  const [passkeys, setPasskeys] = useState<PasskeySummary[]>([])
  const [sessions, setSessions] = useState<SessionSummary[]>([])
  const [apiKeys, setApiKeys] = useState<ApiKeySummary[]>([])
  const [cliList, setCliList] = useState<CliSummary[]>([])
  const [audit, setAudit] = useState<AuditEvent[]>([])
  const [apple, setApple] = useState<AppleStatus | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const [newKeyLabel, setNewKeyLabel] = useState('')
  const [newKeyScopes, setNewKeyScopes] = useState('read')
  const [issuedKey, setIssuedKey] = useState<IssuedApiKey | null>(null)

  const [deviceCode, setDeviceCode] = useState('')
  const [pendingDevice, setPendingDevice] = useState<PendingDeviceInfo | null>(
    null,
  )
  const [editingCliId, setEditingCliId] = useState<string | null>(null)
  const [editInstNick, setEditInstNick] = useState('')
  const [editCredNick, setEditCredNick] = useState('')
  const [confirmInstallRevoke, setConfirmInstallRevoke] = useState<
    string | null
  >(null)
  const [confirmRevokeAllCli, setConfirmRevokeAllCli] = useState(false)
  const [nowMs, setNowMs] = useState(currentTimeMs)

  const loadAll = async () => {
    try {
      const [pks, sess, keys, clis, aud, ap] = await Promise.all([
        authApi.passkeys(),
        authApi.sessions(),
        authApi.apiKeys(),
        authApi.cliList(),
        authApi.audit(20),
        authApi.appleStatus(),
      ])
      setPasskeys(pks)
      setSessions(sess)
      setApiKeys(keys)
      setCliList(clis)
      setAudit(aud)
      setApple(ap)
      setNowMs(currentTimeMs())
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load security state')
    }
  }

  useEffect(() => {
    const ctrl = new AbortController()
    void Promise.all([
      authApi.passkeys(ctrl.signal),
      authApi.sessions(ctrl.signal),
      authApi.apiKeys(ctrl.signal),
      authApi.cliList(ctrl.signal),
      authApi.audit(20, ctrl.signal),
      authApi.appleStatus(ctrl.signal),
    ])
      .then(([pks, sess, keys, clis, aud, ap]) => {
        setPasskeys(pks)
        setSessions(sess)
        setApiKeys(keys)
        setCliList(clis)
        setAudit(aud)
        setApple(ap)
      })
      .catch((e: unknown) => {
        if (e instanceof DOMException && e.name === 'AbortError') return
        setError(
          e instanceof Error ? e.message : 'Failed to load security state',
        )
      })
    return () => {
      ctrl.abort()
    }
  }, [])

  const runAction = async (fn: () => Promise<void>) => {
    setBusy(true)
    setError(null)
    try {
      await fn()
      await loadAll()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Action failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="mx-auto flex max-w-2xl flex-col gap-4 p-4 pb-10">
      <header className="pt-[max(1rem,env(safe-area-inset-top))]">
        <h1 className="text-2xl font-bold tracking-tight">Settings</h1>
        <p className="text-xs text-muted-foreground">
          {appName} · v{__APP_VERSION__}
        </p>
      </header>

      {error && (
        <p
          role="alert"
          className="rounded-xl border border-destructive/40 p-3 text-sm text-destructive"
          style={{ backgroundColor: 'var(--destructive-surface)' }}
        >
          {error}
        </p>
      )}

      <Card title="Appearance">
        <Segmented
          label="Theme"
          options={THEMES}
          value={theme}
          onChange={setThemePref}
        />
      </Card>

      {(storageHealth || backupHealth) && (
        <Card title="Health">
          {storageHealth && (
            <div className="flex items-center justify-between text-sm">
              <span>{storageHealth.label}</span>
              <span
                className={
                  storageHealth.healthy ? 'text-green-600' : 'text-destructive'
                }
              >
                {storageHealth.detail}
              </span>
            </div>
          )}
          {backupHealth && (
            <div className="flex items-center justify-between text-sm">
              <span>{backupHealth.label}</span>
              <span
                className={
                  backupHealth.healthy ? 'text-green-600' : 'text-destructive'
                }
              >
                {backupHealth.detail}
              </span>
            </div>
          )}
        </Card>
      )}

      <Card title="Passkeys" icon={<Fingerprint className="size-4" />}>
        <ul className="flex flex-col gap-2 text-sm">
          {passkeys.map((pk) => (
            <li
              key={pk.id}
              className="flex items-center justify-between gap-2 rounded-xl border p-2.5"
            >
              <div>
                <div className="font-medium">{pk.label}</div>
                <div className="text-xs text-muted-foreground">
                  Last used: {fmtTime(pk.last_used_at_ms)}
                </div>
              </div>
              <Button
                variant="destructive"
                size="sm"
                disabled={
                  busy || (passkeys.length <= 1 && !apple?.login_available)
                }
                onClick={() => {
                  void runAction(async () => {
                    await reauthenticateWithPasskey()
                    await authApi.revokePasskey(pk.id)
                  })
                }}
              >
                Revoke
              </Button>
            </li>
          ))}
        </ul>
        <Button
          variant="outline"
          size="touch"
          disabled={busy || !passkeysSupported()}
          onClick={() => {
            void runAction(async () => {
              await registerPasskey()
            })
          }}
        >
          {busy && <Spinner />}
          Add passkey on this device
        </Button>
      </Card>

      {apple?.configured && (
        <Card
          title="Sign in with Apple"
          icon={<ShieldCheck className="size-4" />}
        >
          <p className="text-sm text-muted-foreground">
            {apple.linked
              ? `Linked${apple.email_hint ? ` (${apple.email_hint})` : ''}.`
              : 'Not linked.'}
          </p>
          {apple.linked ? (
            <Button
              variant="outline"
              size="touch"
              disabled={busy || apple.passkey_count === 0}
              onClick={() => {
                void runAction(async () => {
                  await reauthenticateWithPasskey()
                  await authApi.appleUnlink()
                })
              }}
            >
              Unlink Apple Account
            </Button>
          ) : (
            <Button
              variant="outline"
              size="touch"
              disabled={busy || !passkeysSupported()}
              onClick={() => {
                void runAction(async () => {
                  await reauthenticateWithPasskey()
                  window.location.assign('/api/v1/auth/apple/link')
                })
              }}
            >
              Link Apple Account
            </Button>
          )}
        </Card>
      )}

      <Card title="Active Sessions">
        <ul className="flex flex-col gap-2 text-sm">
          {sessions.map((s) => (
            <li
              key={s.id_prefix}
              className="flex items-center justify-between gap-2 rounded-xl border p-2.5"
            >
              <div>
                <div className="font-medium">
                  {s.device_label} {s.current ? '(this device)' : ''}
                </div>
                <div className="text-xs text-muted-foreground">
                  {s.id_prefix} · Seen: {fmtTime(s.last_seen_at_ms)}
                </div>
              </div>
              {!s.current && (
                <Button
                  variant="destructive"
                  size="sm"
                  disabled={busy}
                  onClick={() => {
                    void runAction(() => authApi.revokeSession(s.id_prefix))
                  }}
                >
                  Revoke
                </Button>
              )}
            </li>
          ))}
        </ul>
      </Card>

      <Card
        title="Connected CLI Installations"
        icon={<Terminal className="size-4" />}
      >
        <div className="flex gap-2">
          <Input
            placeholder="Device code (XXXX-XXXX)"
            value={deviceCode}
            onChange={(e) => {
              setDeviceCode(e.target.value)
            }}
          />
          <Button
            variant="outline"
            disabled={busy || deviceCode.trim() === ''}
            onClick={() => {
              void runAction(async () => {
                setPendingDevice(await authApi.lookupDevice(deviceCode.trim()))
              })
            }}
          >
            Lookup
          </Button>
        </div>
        {pendingDevice && (
          <div className="flex flex-col gap-2 rounded-xl border p-2.5 text-sm sm:flex-row sm:items-center sm:justify-between">
            <div>
              <div className="font-medium">
                {pendingDevice.metadata?.installation_nickname
                  ? `${pendingDevice.metadata.installation_nickname} / ${pendingDevice.metadata.credential_nickname || pendingDevice.device_label}`
                  : pendingDevice.device_label}
              </div>
              <div className="text-xs text-muted-foreground">
                Scopes: {pendingDevice.scopes.join(', ') || 'none'}
              </div>
              {pendingDevice.metadata && (
                <div className="text-xs text-muted-foreground">
                  {[
                    pendingDevice.metadata.client_app,
                    pendingDevice.metadata.client_version &&
                      `v${pendingDevice.metadata.client_version}`,
                    pendingDevice.metadata.platform &&
                      pendingDevice.metadata.arch &&
                      `${pendingDevice.metadata.platform}/${pendingDevice.metadata.arch}`,
                    pendingDevice.metadata.client_type,
                  ]
                    .filter(Boolean)
                    .join(' · ')}
                </div>
              )}
            </div>
            <div className="flex gap-2">
              <Button
                variant="tint"
                size="sm"
                onClick={() => {
                  void runAction(async () => {
                    const code = deviceCode.trim().toUpperCase()
                    const scopes = pendingDevice.scopes.slice().sort()
                    const proof = await reauthenticateWithPasskey({
                      request_kind: 'device',
                      request_id: code,
                      granted_scopes: scopes,
                    })
                    await authApi.approveDevice(code, {
                      granted_scopes: scopes,
                      fresh_auth_proof: proof,
                    })
                    setPendingDevice(null)
                    setDeviceCode('')
                  })
                }}
              >
                Approve
              </Button>
              <Button
                variant="destructive"
                size="sm"
                onClick={() => {
                  void runAction(async () => {
                    await authApi.denyDevice(deviceCode.trim())
                    setPendingDevice(null)
                    setDeviceCode('')
                  })
                }}
              >
                Deny
              </Button>
            </div>
          </div>
        )}
        {(() => {
          const activeCliCount = cliList.filter((c) => !c.revoked_at_ms).length
          const groups = new Map<
            string,
            {
              label: string
              installationId: string | null
              items: CliSummary[]
            }
          >()
          for (const c of cliList) {
            const key = c.installation_id ?? `__ungrouped__:${c.id}`
            const existing = groups.get(key)
            if (existing) {
              existing.items.push(c)
            } else {
              groups.set(key, {
                label:
                  c.installation_nickname ||
                  (c.installation_id
                    ? `Installation ${c.installation_id.slice(0, 8)}`
                    : c.credential_nickname || c.device_label),
                installationId: c.installation_id ?? null,
                items: [c],
              })
            }
          }
          const renderCliItem = (c: CliSummary) => {
            const isExpired =
              !c.revoked_at_ms &&
              c.expires_at_ms != null &&
              c.expires_at_ms <= nowMs
            const heading = c.credential_nickname || c.device_label
            const clientInfo = [
              c.client_app,
              c.client_version ? `v${c.client_version}` : null,
              c.platform && c.arch
                ? `${c.platform}/${c.arch}`
                : c.platform || c.arch,
              c.client_type,
              c.auth_method,
            ]
              .filter(Boolean)
              .join(' · ')
            const isEditing = editingCliId === c.id
            return (
              <li
                key={c.id}
                className="flex flex-col gap-2 rounded-xl border p-2.5"
              >
                <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                  <div className="min-w-0">
                    <div className="font-medium break-words">
                      {heading}{' '}
                      {c.revoked_at_ms
                        ? '(revoked)'
                        : isExpired
                          ? '(expired)'
                          : ''}
                    </div>
                    {clientInfo && (
                      <div className="text-xs text-muted-foreground">
                        {clientInfo}
                      </div>
                    )}
                    <div className="text-xs text-muted-foreground">
                      Scopes: {c.scopes.join(', ') || 'none'}
                    </div>
                    <div className="text-xs text-muted-foreground">
                      Created: {fmtTime(c.created_at_ms)} · Last used:{' '}
                      {fmtTime(c.last_used_at_ms)}
                      {c.expires_at_ms
                        ? ` · Expires: ${fmtTime(c.expires_at_ms)}`
                        : ''}
                      {c.idle_timeout_secs
                        ? ` · Idle: ${String(Math.round(c.idle_timeout_secs / 86_400))}d`
                        : ''}
                    </div>
                    {(c.initial_source_ip || c.latest_source_ip) && (
                      <div className="text-xs text-muted-foreground">
                        Server-observed IP:{' '}
                        {c.latest_source_ip ?? c.initial_source_ip}
                        {c.initial_source_ip &&
                        c.latest_source_ip &&
                        c.initial_source_ip !== c.latest_source_ip
                          ? ` (initial: ${c.initial_source_ip})`
                          : ''}
                      </div>
                    )}
                  </div>
                  {!c.revoked_at_ms && (
                    <div className="flex flex-wrap gap-1.5">
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        onClick={() => {
                          setEditingCliId(isEditing ? null : c.id)
                          setEditInstNick(c.installation_nickname || '')
                          setEditCredNick(
                            c.credential_nickname || c.device_label,
                          )
                          setConfirmInstallRevoke(null)
                        }}
                      >
                        Rename
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        onClick={() => {
                          void runAction(() => authApi.clearCliMetadata(c.id))
                        }}
                      >
                        Clear metadata
                      </Button>
                      <Button
                        variant="destructive"
                        size="sm"
                        disabled={busy}
                        onClick={() => {
                          void runAction(() => authApi.revokeCli(c.id))
                        }}
                      >
                        Revoke
                      </Button>
                    </div>
                  )}
                </div>
                {isEditing && (
                  <div className="flex flex-col gap-2 border-t pt-2">
                    <div className="grid gap-2 sm:grid-cols-2">
                      <div className="flex flex-col gap-1">
                        <Label htmlFor={`inst-nick-${c.id}`}>
                          Installation nickname
                        </Label>
                        <Input
                          id={`inst-nick-${c.id}`}
                          value={editInstNick}
                          onChange={(e) => {
                            setEditInstNick(e.target.value)
                          }}
                        />
                      </div>
                      <div className="flex flex-col gap-1">
                        <Label htmlFor={`cred-nick-${c.id}`}>
                          Credential nickname
                        </Label>
                        <Input
                          id={`cred-nick-${c.id}`}
                          value={editCredNick}
                          onChange={(e) => {
                            setEditCredNick(e.target.value)
                          }}
                        />
                      </div>
                    </div>
                    <div className="flex gap-2">
                      <Button
                        variant="tint"
                        size="sm"
                        disabled={busy}
                        onClick={() => {
                          void runAction(async () => {
                            await authApi.renameCli(c.id, {
                              installation_nickname:
                                editInstNick.trim() || undefined,
                              credential_nickname:
                                editCredNick.trim() || undefined,
                            })
                            setEditingCliId(null)
                          })
                        }}
                      >
                        Save
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        onClick={() => {
                          setEditingCliId(null)
                        }}
                      >
                        Cancel
                      </Button>
                    </div>
                  </div>
                )}
              </li>
            )
          }
          return (
            <div className="flex flex-col gap-3">
              {Array.from(groups.entries()).map(([key, group]) => {
                const activeInGroup = group.items.filter(
                  (c) => !c.revoked_at_ms,
                ).length
                const isConfirmingInstall =
                  group.installationId != null &&
                  confirmInstallRevoke === group.installationId
                return (
                  <div
                    key={key}
                    className="flex flex-col gap-2 rounded-xl border p-2.5 text-sm"
                  >
                    {group.installationId && (
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
                        <div className="min-w-0">
                          <div className="font-semibold break-words">
                            {group.label}
                          </div>
                          <div className="text-xs text-muted-foreground">
                            Installation ID: {group.installationId} ·{' '}
                            {activeInGroup} active / {group.items.length} total
                          </div>
                        </div>
                        {activeInGroup > 0 && (
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={busy}
                            onClick={() => {
                              setConfirmInstallRevoke(
                                isConfirmingInstall
                                  ? null
                                  : group.installationId,
                              )
                            }}
                          >
                            Revoke installation
                          </Button>
                        )}
                      </div>
                    )}
                    {isConfirmingInstall && group.installationId && (
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/40 p-2 text-xs">
                        <span>
                          Revoke all active credentials for this installation?
                        </span>
                        <div className="flex gap-1.5">
                          <Button
                            variant="destructive"
                            size="sm"
                            disabled={busy}
                            onClick={() => {
                              const targetId = group.installationId
                              if (!targetId) return
                              void runAction(async () => {
                                await authApi.revokeInstallation(targetId)
                                setConfirmInstallRevoke(null)
                              })
                            }}
                          >
                            Confirm revoke installation
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={busy}
                            onClick={() => {
                              setConfirmInstallRevoke(null)
                            }}
                          >
                            Cancel
                          </Button>
                        </div>
                      </div>
                    )}
                    <ul className="flex flex-col gap-2">
                      {group.items.map(renderCliItem)}
                    </ul>
                  </div>
                )
              })}
              {activeCliCount > 0 && (
                <div className="flex flex-col gap-2 border-t pt-2">
                  {confirmRevokeAllCli ? (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/40 p-2 text-xs">
                      <span>
                        Revoke all {activeCliCount} active CLI credentials?
                      </span>
                      <div className="flex gap-1.5">
                        <Button
                          variant="destructive"
                          size="sm"
                          disabled={busy}
                          onClick={() => {
                            void runAction(async () => {
                              await authApi.revokeAllCli()
                              setConfirmRevokeAllCli(false)
                            })
                          }}
                        >
                          Confirm revoke all
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={busy}
                          onClick={() => {
                            setConfirmRevokeAllCli(false)
                          }}
                        >
                          Cancel
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <Button
                      variant="destructive"
                      size="sm"
                      disabled={busy}
                      onClick={() => {
                        setConfirmRevokeAllCli(true)
                      }}
                    >
                      Revoke all CLI credentials
                    </Button>
                  )}
                </div>
              )}
            </div>
          )
        })()}
      </Card>

      <Card title="API Keys" icon={<KeyRound className="size-4" />}>
        <div className="grid gap-2 sm:grid-cols-2">
          <div className="flex flex-col gap-1">
            <Label htmlFor="ak-label">Label</Label>
            <Input
              id="ak-label"
              value={newKeyLabel}
              placeholder="e.g. Automation"
              onChange={(e) => {
                setNewKeyLabel(e.target.value)
              }}
            />
          </div>
          <div className="flex flex-col gap-1">
            <Label htmlFor="ak-scopes">Scopes (comma-separated)</Label>
            <Input
              id="ak-scopes"
              value={newKeyScopes}
              onChange={(e) => {
                setNewKeyScopes(e.target.value)
              }}
            />
          </div>
        </div>
        <Button
          variant="outline"
          disabled={busy || newKeyLabel.trim() === ''}
          onClick={() => {
            void runAction(async () => {
              const label = newKeyLabel.trim()
              const scopes = newKeyScopes
                .split(',')
                .map((s) => s.trim())
                .filter(Boolean)
                .sort()
              const proof = await reauthenticateWithPasskey({
                request_kind: 'api_key',
                request_id: label,
                granted_scopes: scopes,
              })
              const issued = await authApi.createApiKey(label, scopes, proof)
              setIssuedKey(issued)
              setNewKeyLabel('')
            })
          }}
        >
          Create API key
        </Button>
        {issuedKey && (
          <div className="rounded-xl border p-3 text-xs">
            <div className="font-semibold">
              Copy this key now (shown only once):
            </div>
            <code className="mt-1 block font-mono break-all">
              {issuedKey.token}
            </code>
          </div>
        )}
        <ul className="flex flex-col gap-2 text-sm">
          {apiKeys.map((k) => (
            <li
              key={k.id}
              className="flex items-center justify-between gap-2 rounded-xl border p-2.5"
            >
              <div>
                <div className="font-medium">
                  {k.label} {k.revoked_at_ms ? '(revoked)' : ''}
                </div>
                <div className="text-xs text-muted-foreground">
                  Scopes: {k.scopes.join(', ') || 'none'}
                </div>
              </div>
              {!k.revoked_at_ms && (
                <div className="flex gap-1.5">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={busy}
                    onClick={() => {
                      void runAction(async () => {
                        const proof = await reauthenticateWithPasskey({
                          request_kind: 'api_key_rotate',
                          request_id: k.id,
                          granted_scopes: [],
                        })
                        setIssuedKey(await authApi.rotateApiKey(k.id, proof))
                      })
                    }}
                  >
                    Rotate
                  </Button>
                  <Button
                    variant="destructive"
                    size="sm"
                    disabled={busy}
                    onClick={() => {
                      void runAction(() => authApi.revokeApiKey(k.id))
                    }}
                  >
                    Revoke
                  </Button>
                </div>
              )}
            </li>
          ))}
        </ul>
      </Card>

      <Card title="Audit Activity" icon={<Activity className="size-4" />}>
        <ul className="flex flex-col gap-1.5 text-xs">
          {audit.map((ev) => (
            <li
              key={ev.id}
              className="flex items-center justify-between gap-2 border-b pb-1 last:border-0"
            >
              <span className="font-mono">
                {ev.actor_kind}: {ev.action} ({ev.outcome})
              </span>
              <span className="text-muted-foreground">{fmtTime(ev.ts_ms)}</span>
            </li>
          ))}
        </ul>
      </Card>

      <Button
        variant="destructive"
        size="touch"
        onClick={() => {
          void authApi.logout().finally(() => {
            onSignedOut()
          })
        }}
      >
        <LogOut /> Sign out
      </Button>
    </div>
  )
}
