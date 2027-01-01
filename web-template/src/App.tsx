export function App() {
  return (
    <main className="mx-auto flex min-h-dvh max-w-xl flex-col items-center justify-center gap-3 px-6 text-center">
      <h1 className="text-3xl font-bold tracking-tight">FoundryKit</h1>
      <p className="text-sm text-muted-foreground">
        Reusable single-owner Rust full-stack application shell.
      </p>
      <p className="text-xs text-muted-foreground">v{__APP_VERSION__}</p>
    </main>
  )
}
