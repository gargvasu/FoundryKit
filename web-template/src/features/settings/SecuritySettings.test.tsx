import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { authApi } from '@/lib/authApi'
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
    renameCli: vi.fn().mockResolvedValue({}),
    revokeCli: vi.fn().mockResolvedValue(undefined),
    revokeInstallation: vi.fn().mockResolvedValue({
      installation_id: 'inst_1',
      revoked_count: 2,
    }),
    revokeAllCli: vi.fn().mockResolvedValue({ revoked_count: 2 }),
    clearCliMetadata: vi.fn().mockResolvedValue(undefined),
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

  it('displays v2 metadata, legacy fallback, rename, and installation-wide revoke confirmation', async () => {
    vi.mocked(authApi.cliList).mockResolvedValue([
      {
        id: 'cli_meta',
        device_label: 'Mac Mini',
        scopes: ['tasks:read', 'tasks:write'],
        created_at_ms: 1000,
        last_used_at_ms: 2000,
        installation_id: 'inst_1',
        installation_nickname: 'Mac Mini M4',
        credential_nickname: 'Personal CLI',
        client_app: 'dayplan',
        client_version: '0.3.0',
        platform: 'macos',
        arch: 'aarch64',
        client_type: 'interactive_cli',
        auth_method: 'pkce',
      },
      {
        id: 'cli_legacy',
        device_label: 'Legacy Laptop',
        scopes: ['tasks:read'],
        created_at_ms: 1000,
        last_used_at_ms: null,
      },
    ])

    render(<SecuritySettings appName="DayPlan" onSignedOut={() => {}} />)
    expect(await screen.findByText('Mac Mini M4')).toBeInTheDocument()
    expect(screen.getByText('Personal CLI')).toBeInTheDocument()
    expect(
      screen.getByText(/Installation ID: inst_1 · 1 active \/ 1 total/),
    ).toBeInTheDocument()
    expect(
      screen.getByText(
        'dayplan · v0.3.0 · macos/aarch64 · interactive_cli · pkce',
      ),
    ).toBeInTheDocument()
    expect(screen.getByText('Legacy Laptop')).toBeInTheDocument()

    // Rename credential + installation
    const renameBtn = screen.getAllByRole('button', { name: 'Rename' })[0]
    expect(renameBtn).toBeDefined()
    if (renameBtn) fireEvent.click(renameBtn)
    fireEvent.change(screen.getByLabelText('Installation nickname'), {
      target: { value: 'Studio M4' },
    })
    fireEvent.change(screen.getByLabelText('Credential nickname'), {
      target: { value: 'Main CLI' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => {
      expect(authApi.renameCli).toHaveBeenCalledWith('cli_meta', {
        installation_nickname: 'Studio M4',
        credential_nickname: 'Main CLI',
      })
    })

    // Installation-wide revoke requires explicit confirmation
    fireEvent.click(screen.getByRole('button', { name: 'Revoke installation' }))
    expect(
      screen.getByText('Revoke all active credentials for this installation?'),
    ).toBeInTheDocument()
    fireEvent.click(
      screen.getByRole('button', { name: 'Confirm revoke installation' }),
    )
    await waitFor(() => {
      expect(authApi.revokeInstallation).toHaveBeenCalledWith('inst_1')
    })

    // Revoke all CLI credentials requires explicit confirmation
    fireEvent.click(
      screen.getByRole('button', { name: 'Revoke all CLI credentials' }),
    )
    expect(
      screen.getByText('Revoke all 2 active CLI credentials?'),
    ).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Confirm revoke all' }))
    await waitFor(() => {
      expect(authApi.revokeAllCli).toHaveBeenCalled()
    })

    // Clear metadata action calls backend endpoint
    const clearBtn = screen.getAllByRole('button', {
      name: 'Clear metadata',
    })[0]
    expect(clearBtn).toBeDefined()
    if (clearBtn) fireEvent.click(clearBtn)
    await waitFor(() => {
      expect(authApi.clearCliMetadata).toHaveBeenCalledWith('cli_meta')
    })
  })
})
