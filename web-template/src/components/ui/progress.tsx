import { cn } from '@/lib/utils'

export function ProgressBar({
  completed,
  total,
  className,
  label,
}: {
  completed: number
  total: number
  className?: string
  label: string
}) {
  const pct = total > 0 ? Math.round((completed / total) * 100) : 0
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={total}
      aria-valuenow={completed}
      className={cn(
        'h-1 w-full overflow-hidden rounded-full bg-muted',
        className,
      )}
    >
      <div
        className="h-full rounded-full bg-tint transition-[width] duration-300"
        style={{ width: `${String(pct)}%` }}
      />
    </div>
  )
}

export function ProgressRing({
  completed,
  total,
  size = 64,
}: {
  completed: number
  total: number
  size?: number
}) {
  const stroke = 6
  const r = (size - stroke) / 2
  const c = 2 * Math.PI * r
  const frac = total > 0 ? completed / total : 0
  const pct = Math.round(frac * 100)
  return (
    <div
      className="relative grid shrink-0 place-items-center"
      style={{ width: size, height: size }}
      role="img"
      aria-label={`${String(pct)} percent complete`}
    >
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          strokeWidth={stroke}
          className="stroke-muted"
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={c * (1 - frac)}
          className="stroke-tint transition-[stroke-dashoffset] duration-500"
        />
      </svg>
      <span className="absolute text-sm font-semibold tabular-nums">
        {pct}%
      </span>
    </div>
  )
}
