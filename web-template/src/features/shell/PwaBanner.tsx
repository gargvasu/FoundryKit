import { RefreshCw, WifiOff } from 'lucide-react'
import { useSyncExternalStore } from 'react'
import { Button } from '@/components/ui/button'
import { applySwUpdate, hasSwUpdate, subscribeSwUpdate } from '@/pwa'

function subscribeOnline(cb: () => void): () => void {
  window.addEventListener('online', cb)
  window.addEventListener('offline', cb)
  return () => {
    window.removeEventListener('online', cb)
    window.removeEventListener('offline', cb)
  }
}

function getOnline(): boolean {
  return typeof navigator === 'undefined' ? true : navigator.onLine
}

/** Shows a clear offline warning or a non-disruptive update prompt when a new build is ready. */
export function PwaBanner() {
  const online = useSyncExternalStore(subscribeOnline, getOnline, () => true)
  const updateReady = useSyncExternalStore(
    subscribeSwUpdate,
    hasSwUpdate,
    () => false,
  )

  if (!online) {
    return (
      <div
        role="status"
        aria-live="polite"
        className="mt-3 flex items-center gap-2 rounded-xl border border-[var(--destructive-border)] bg-[var(--destructive-surface)] px-3 py-2 text-xs text-destructive"
      >
        <WifiOff className="size-4 shrink-0" aria-hidden="true" />
        <span>Offline — changes cannot be saved until you reconnect.</span>
      </div>
    )
  }

  if (!updateReady) return null

  return (
    <div
      role="status"
      aria-live="polite"
      className="mt-3 flex items-center justify-between gap-3 rounded-xl border bg-card px-3 py-2 text-xs text-foreground"
    >
      <span className="flex items-center gap-2">
        <RefreshCw className="size-4 shrink-0 text-tint" aria-hidden="true" />A
        new version of this app is ready.
      </span>
      <Button
        size="sm"
        variant="outline"
        className="h-8 px-3 text-xs"
        onClick={() => {
          applySwUpdate()
        }}
      >
        Refresh
      </Button>
    </div>
  )
}
