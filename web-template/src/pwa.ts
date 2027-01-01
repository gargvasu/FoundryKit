/**
 * Progressive Web App service-worker lifecycle.
 *
 * Updates stay in `waiting` until the user explicitly chooses to refresh, so a
 * deploy never interrupts or discards an in-progress task edit.
 */
let waitingWorker: ServiceWorker | null = null
let refreshing = false
let lastCheckAt = 0
const CHECK_INTERVAL_MS = 5 * 60 * 1000
const listeners = new Set<() => void>()

function emit(): void {
  listeners.forEach((l) => {
    l()
  })
}

function setWaiting(worker: ServiceWorker | null): void {
  if (waitingWorker === worker) return
  waitingWorker = worker
  emit()
}

export function hasSwUpdate(): boolean {
  return waitingWorker !== null
}

export function subscribeSwUpdate(cb: () => void): () => void {
  listeners.add(cb)
  return () => {
    listeners.delete(cb)
  }
}

/** Activates the waiting service worker and reloads once it takes control. */
export function applySwUpdate(): void {
  if (!waitingWorker) {
    window.location.reload()
    return
  }
  waitingWorker.postMessage({ type: 'SKIP_WAITING' })
}

export function registerServiceWorker(): void {
  if (!('serviceWorker' in navigator)) return

  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (refreshing) return
    refreshing = true
    window.location.reload()
  })

  window.addEventListener('load', () => {
    navigator.serviceWorker
      .register('/sw.js', { updateViaCache: 'none' })
      .then((reg) => {
        if (reg.waiting && navigator.serviceWorker.controller) {
          setWaiting(reg.waiting)
        }

        reg.addEventListener('updatefound', () => {
          const installing = reg.installing
          if (!installing) return
          installing.addEventListener('statechange', () => {
            if (
              installing.state === 'installed' &&
              navigator.serviceWorker.controller
            ) {
              setWaiting(installing)
            }
          })
        })

        document.addEventListener('visibilitychange', () => {
          if (document.visibilityState !== 'visible') return
          const now = Date.now()
          if (now - lastCheckAt < CHECK_INTERVAL_MS) return
          lastCheckAt = now
          void reg.update().catch(() => {
            // Offline or unreachable: retry on next foreground visit.
          })
        })
      })
      .catch(() => {
        // Offline shell is a progressive enhancement; the app works without it.
      })
  })
}
