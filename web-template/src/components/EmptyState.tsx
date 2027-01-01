import type { ReactNode } from 'react'

export function EmptyState({
  icon,
  title,
  children,
}: {
  icon: ReactNode
  title: string
  children?: ReactNode
}) {
  return (
    <div className="flex flex-col items-center gap-2 px-6 py-8 text-center text-muted-foreground">
      <div className="text-tint [&_svg]:size-8">{icon}</div>
      <p className="font-medium text-foreground">{title}</p>
      {children && <p className="max-w-xs text-sm">{children}</p>}
    </div>
  )
}
