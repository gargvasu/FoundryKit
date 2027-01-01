import { KeyRound } from 'lucide-react'
import { useState, type SyntheticEvent } from 'react'
import { Button } from '@/components/ui/button'
import { Input, Label } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { ApiError } from '@/lib/api'
import type { AuthState } from '@/lib/authApi'
import { AuthLayout } from './AuthLayout.tsx'
import { PasskeyError, passkeysSupported, registerPasskey } from './passkeys.ts'

export function SetupScreen({
  appName = 'App',
  onAuthenticated,
}: {
  appName?: string
  onAuthenticated: (state: AuthState) => void
}) {
  const [code, setCode] = useState('')
  const [label, setLabel] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const supported = passkeysSupported()

  const submit = async (e: SyntheticEvent) => {
    e.preventDefault()
    if (code.trim() === '') return
    setBusy(true)
    setError(null)
    try {
      const next = await registerPasskey(code.trim(), label)
      onAuthenticated(next)
    } catch (err) {
      if (err instanceof PasskeyError || err instanceof ApiError) {
        setError(err.message)
      } else {
        setError('Setup failed. Please try again.')
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <AuthLayout
      title={`Set up ${appName}`}
      subtitle="Enter the one-time setup or recovery code, then create a passkey on this device."
    >
      <form
        onSubmit={(e) => {
          void submit(e)
        }}
        className="flex flex-col gap-3"
      >
        <Label htmlFor="setup-code">Setup / recovery code</Label>
        <Input
          id="setup-code"
          value={code}
          onChange={(e) => {
            setCode(e.target.value)
          }}
          autoComplete="one-time-code"
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          disabled={busy}
          className="font-mono"
        />
        <Label htmlFor="passkey-label">Device label (optional)</Label>
        <Input
          id="passkey-label"
          value={label}
          placeholder="e.g. Primary Laptop"
          onChange={(e) => {
            setLabel(e.target.value)
          }}
          disabled={busy}
        />
        <Button
          type="submit"
          variant="tint"
          size="touch"
          disabled={busy || code.trim() === '' || !supported}
        >
          {busy ? <Spinner className="text-white" /> : <KeyRound />}
          Create passkey
        </Button>
        {!supported && (
          <p role="alert" className="text-sm text-destructive">
            This browser does not support passkeys.
          </p>
        )}
        <p
          role="alert"
          aria-live="assertive"
          className="min-h-5 text-sm text-destructive"
        >
          {error}
        </p>
      </form>
    </AuthLayout>
  )
}
