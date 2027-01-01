import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { App } from './App.tsx'

describe('App shell', () => {
  it('renders heading', () => {
    render(<App />)
    expect(
      screen.getByRole('heading', { name: 'FoundryKit' }),
    ).toBeInTheDocument()
  })
})
