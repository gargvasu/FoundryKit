import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { App } from './App.tsx'

vi.mock('@/lib/authApi', () => ({
  authApi: {
    status: vi.fn().mockResolvedValue({
      state: 'login_required',
      apple_enabled: false,
      apple_login_available: false,
    }),
  },
}))

describe('App auth gate', () => {
  it('renders login screen when login_required', async () => {
    render(<App />)
    expect(
      await screen.findByRole('button', { name: /Sign in with passkey/i }),
    ).toBeInTheDocument()
  })
})
