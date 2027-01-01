import { AlertTriangle, RotateCw } from 'lucide-react'
import { Button } from '@/components/ui/button'
import type { ApiError } from '@/lib/api'

export function ErrorState({
  error,
  onRetry,
  title = 'Something went wrong',
}: {
  error: ApiError
  onRetry: () => void
  title?: string
}) {
  const unknown = error.outcomeUnknown
  return (
    <div
      role="alert"
      className="flex flex-col items-center gap-3 rounded-2xl border bg-card px-6 py-10 text-center"
    >
      <AlertTriangle
        className={
          unknown ? 'size-8 text-amber-500' : 'size-8 text-destructive'
        }
      />
      <h2 className="text-base font-semibold">{title}</h2>
      <p className="max-w-sm text-sm text-muted-foreground">
        {unknown
          ? 'The change may not have been saved — reload to check.'
          : error.message}
      </p>
      <Button variant="outline" size="touch" onClick={onRetry}>
        <RotateCw /> {unknown ? 'Reload' : 'Retry'}
      </Button>
    </div>
  )
}
