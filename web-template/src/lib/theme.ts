import { useSyncExternalStore } from 'react'

export type ThemePref = 'system' | 'light' | 'dark'
export const THEME_KEY = 'foundry.theme'

const listeners = new Set<() => void>()

function readPref(): ThemePref {
  try {
    const raw = localStorage.getItem(THEME_KEY)
    if (raw === 'light' || raw === 'dark' || raw === 'system') return raw
  } catch {
    // Restricted storage environment.
  }
  return 'system'
}

function applyTheme(pref: ThemePref): void {
  const root = document.documentElement
  root.classList.remove('light', 'dark')
  if (pref === 'light' || pref === 'dark') {
    root.classList.add(pref)
  }
  const dark =
    pref === 'dark' ||
    (pref === 'system' &&
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-color-scheme: dark)').matches)
  const meta = document.querySelector('meta[name="theme-color"]')
  if (meta) meta.setAttribute('content', dark ? '#0a0a0a' : '#ffffff')
}

export function setThemePref(pref: ThemePref): void {
  try {
    localStorage.setItem(THEME_KEY, pref)
  } catch {
    // Ignore storage write errors.
  }
  applyTheme(pref)
  listeners.forEach((l) => {
    l()
  })
}

export function useThemePref(): ThemePref {
  return useSyncExternalStore(
    (cb) => {
      listeners.add(cb)
      return () => {
        listeners.delete(cb)
      }
    },
    readPref,
    () => 'system',
  )
}
