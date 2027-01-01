import { cn } from '@/lib/utils'

export interface SegmentOption<V extends string> {
  value: V
  label: string
}

/** Pill-style single-choice control. Scrolls horizontally when it does not fit. */
export function Segmented<V extends string>({
  options,
  value,
  onChange,
  label,
  className,
}: {
  options: SegmentOption<V>[]
  value: V | null
  onChange: (v: V) => void
  label: string
  className?: string
}) {
  return (
    <div
      role="group"
      aria-label={label}
      className={cn(
        'flex [scrollbar-width:none] gap-1 overflow-x-auto rounded-xl bg-muted p-1 [&::-webkit-scrollbar]:hidden',
        className,
      )}
    >
      {options.map((o) => {
        const active = o.value === value
        return (
          <button
            key={o.value}
            type="button"
            aria-pressed={active}
            onClick={() => {
              onChange(o.value)
            }}
            className={cn(
              'h-10 shrink-0 rounded-lg px-3.5 text-sm font-medium whitespace-nowrap transition-colors outline-none focus-visible:ring-3 focus-visible:ring-ring/50',
              active
                ? 'bg-background text-foreground shadow-sm'
                : 'text-muted-foreground',
            )}
          >
            {o.label}
          </button>
        )
      })}
    </div>
  )
}
