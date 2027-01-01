import { useEffect, useState } from 'react'
import { DeviceAuthPage } from '@/features/auth/DeviceAuthPage'
import { LoginScreen } from '@/features/auth/LoginScreen'
import { SetupScreen } from '@/features/auth/SetupScreen'
import { SecuritySettings } from '@/features/settings/SecuritySettings'
import { PwaBanner } from '@/features/shell/PwaBanner'
import { setUnauthorizedHandler } from '@/lib/api'
import { authApi, type AuthState } from '@/lib/authApi'

const APP_NAME = 'FoundryKit'

export function App() {
  const [authState, setAuthState] = useState<AuthState | null>(null)
  const [appleAvailable, setAppleAvailable] = useState(false)

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setAuthState('login_required')
    })
    const ctrl = new AbortController()
    authApi
      .status(ctrl.signal)
      .then((s) => {
        setAuthState(s.state)
        setAppleAvailable(s.apple_login_available)
      })
      .catch(() => {
        setAuthState('login_required')
      })
    return () => {
      ctrl.abort()
      setUnauthorizedHandler(null)
    }
  }, [])

  if (authState === null) {
    return (
      <main className="flex min-h-dvh items-center justify-center p-6 text-sm text-muted-foreground">
        Loading…
      </main>
    )
  }

  return (
    <>
      <PwaBanner />
      {authState === 'setup_required' && (
        <SetupScreen
          appName={APP_NAME}
          onAuthenticated={(s) => {
            setAuthState(s)
          }}
        />
      )}
      {authState === 'login_required' && (
        <LoginScreen
          appName={APP_NAME}
          appleLoginAvailable={appleAvailable}
          onAuthenticated={(s) => {
            setAuthState(s)
          }}
        />
      )}
      {authState === 'authenticated' &&
        (window.location.pathname === '/auth/device' ? (
          <DeviceAuthPage appName={APP_NAME} mode="device" />
        ) : window.location.pathname === '/auth/authorize' ? (
          <DeviceAuthPage appName={APP_NAME} mode="pkce" />
        ) : window.location.pathname === '/auth/success' ? (
          <main className="mx-auto flex min-h-dvh w-full max-w-md flex-col justify-center gap-4 p-6 text-center">
            <h1 className="text-2xl font-bold">Authorization complete</h1>
            <p className="text-sm text-muted-foreground">
              You can close this tab and return to your application or terminal.
            </p>
            <a href="/" className="text-sm font-medium text-tint underline">
              Back to {APP_NAME}
            </a>
          </main>
        ) : (
          <SecuritySettings
            appName={APP_NAME}
            onSignedOut={() => {
              setAuthState('login_required')
            }}
          />
        ))}
    </>
  )
}
