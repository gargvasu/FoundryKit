import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { authApi } from '@/lib/authApi'
import { DeviceAuthPage } from './DeviceAuthPage'

describe('DeviceAuthPage', () => {
  afterEach(() => {
    vi.restoreAllMocks()
    window.history.replaceState({}, '', '/')
  })

  it('prefills user_code, displays metadata and scopes, and approves only after click', async () => {
    window.history.replaceState({}, '', '/auth/device?user_code=abcd-1234')
    const lookupSpy = vi.spyOn(authApi, 'lookupDevice').mockResolvedValue({
      device_label: 'Personal Mac',
      scopes: ['tasks:read', 'tasks:write'],
      expires_at_ms: Date.now() + 300_000,
      metadata: {
        client_app: 'dayplan',
        client_version: '0.2.0',
        platform: 'macos',
        arch: 'aarch64',
      },
    })
    const approveSpy = vi
      .spyOn(authApi, 'approveDevice')
      .mockResolvedValue({ cli_id: 'cli_123' })

    render(<DeviceAuthPage appName="DayPlan" />)

    await waitFor(() => {
      expect(lookupSpy).toHaveBeenCalledWith('ABCD-1234')
    })
    expect(await screen.findByText('Personal Mac')).toBeInTheDocument()
    expect(screen.getByText('tasks:read')).toBeInTheDocument()
    expect(screen.getByText('tasks:write')).toBeInTheDocument()
    expect(approveSpy).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: 'Approve' }))
    expect(await screen.findByText('Device approved')).toBeInTheDocument()
    expect(approveSpy).toHaveBeenCalledWith('ABCD-1234')
  })

  it('supports manual lookup and explicit denial', async () => {
    vi.spyOn(authApi, 'lookupDevice').mockResolvedValue({
      device_label: 'Test CLI',
      scopes: ['tasks:read'],
      expires_at_ms: Date.now() + 300_000,
    })
    const denySpy = vi
      .spyOn(authApi, 'denyDevice')
      .mockResolvedValue(undefined)

    render(<DeviceAuthPage appName="FoundryKit" />)
    fireEvent.change(screen.getByLabelText('Device code'), {
      target: { value: 'wxyz-5678' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Review' }))
    expect(await screen.findByText('Test CLI')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Deny' }))
    expect(await screen.findByText('Authorization denied')).toBeInTheDocument()
    expect(denySpy).toHaveBeenCalledWith('WXYZ-5678')
  })

  it('shows an error for invalid or expired codes', async () => {
    vi.spyOn(authApi, 'lookupDevice').mockRejectedValue(
      new Error('device code not found or expired'),
    )
    window.history.replaceState({}, '', '/auth/device?user_code=DEAD-BEEF')
    render(<DeviceAuthPage appName="FoundryKit" />)
    expect(
      await screen.findByText('device code not found or expired'),
    ).toBeInTheDocument()
  })
})
