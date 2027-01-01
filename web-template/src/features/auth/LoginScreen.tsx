import { Fingerprint } from 'lucide-react'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { ApiError } from '@/lib/api'
import type { AuthState } from '@/lib/authApi'
import { AuthLayout } from './AuthLayout.tsx'
import {
  PasskeyError,
  passkeysSupported,
  signInWithPasskey,
} from './passkeys.ts'

const AUTH_ERRORS: Record<string, string> = {
  apple_cancelled: 'Apple sign-in was cancelled.',
  apple_unlinked: 'This Apple Account is not linked.',
  apple_expired: 'The sign-in attempt expired. Please try again.',
  apple_unreachable: 'Could not reach Apple right now. Please try again.',
  apple_unavailable: 'Sign in with Apple is not available.',
  apple_failed: 'Apple sign-in failed. Please try again.',
  reauth_required: 'Verify your passkey first to manage Apple Account linking.',
}

function readAuthError(): string | null {
  try {
    const code = new URLSearchParams(window.location.search).get('auth_error')
    return code ? (AUTH_ERRORS[code] ?? 'Sign-in failed.') : null
  } catch {
    return null
  }
}

export function LoginScreen({
  appName = 'App',
  appleLoginAvailable = false,
  onAuthenticated,
}: {
  appName?: string
  appleLoginAvailable?: boolean
  onAuthenticated: (state: AuthState) => void
}) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(() => readAuthError())
  const supported = passkeysSupported()

  const signIn = async () => {
    setBusy(true)
    setError(null)
    try {
      onAuthenticated(await signInWithPasskey())
    } catch (e) {
      if (e instanceof PasskeyError || e instanceof ApiError) {
        setError(e.message)
      } else {
        setError('Sign-in failed. Please try again.')
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <AuthLayout title={appName} subtitle="Sign in to continue.">
      <div className="flex flex-col gap-3">
        <Button
          variant="tint"
          size="touch"
          disabled={busy || !supported}
          onClick={() => {
            void signIn()
          }}
        >
          {busy ? <Spinner className="text-white" /> : <Fingerprint />}
          Sign in with passkey
        </Button>
        {appleLoginAvailable && (
          <a
            href="/api/v1/auth/apple/login"
            className="inline-flex h-11 w-full items-center justify-center rounded-xl bg-black px-4 text-[17px] font-medium text-white transition-opacity hover:opacity-90 dark:border dark:border-white/20"
          >
            Sign in with Apple
          </a>
        )}
        {!supported && !appleLoginAvailable && (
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
      </div>
    </AuthLayout>
  )
}
