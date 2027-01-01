import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { SecuritySettings } from './SecuritySettings.tsx'

vi.mock('@/lib/authApi', () => ({
  authApi: {
    passkeys: vi.fn().mockResolvedValue([
      {
        id: 'pk_1',
        label: 'Primary Key',
        created_at_ms: 1000,
        last_used_at_ms: 2000,
      },
    ]),
    sessions: vi.fn().mockResolvedValue([
      {
        id_prefix: 'abcdef12',
        device_label: 'Browser',
        created_at_ms: 1000,
        last_seen_at_ms: 2000,
        expires_at_ms: 999999,
        current: true,
      },
    ]),
    apiKeys: vi.fn().mockResolvedValue([]),
    cliList: vi.fn().mockResolvedValue([]),
    audit: vi.fn().mockResolvedValue([]),
    appleStatus: vi.fn().mockResolvedValue({
      configured: false,
      enabled: false,
      linked: false,
      login_available: false,
      passkey_count: 1,
      success_count: 0,
      failure_count: 0,
    }),
    logout: vi.fn().mockResolvedValue(undefined),
  },
}))

describe('SecuritySettings', () => {
  it('renders passkey, sessions, CLI, API keys, and disables revoking last passkey', async () => {
    render(<SecuritySettings appName="Notes" onSignedOut={() => {}} />)
    expect(await screen.findByText('Primary Key')).toBeInTheDocument()
    expect(screen.getByText(/Active Sessions/)).toBeInTheDocument()
    expect(screen.getByText(/Connected CLI Installations/)).toBeInTheDocument()
    expect(screen.getByText(/API Keys/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Revoke' })).toBeDisabled()
  })
})
