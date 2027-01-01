// Pre-paint theme initialization; keeps localStorage key in sync with src/lib/theme.ts.
;(function () {
  try {
    var pref = localStorage.getItem('foundry.theme')
    var dark =
      pref === 'dark' ||
      (pref !== 'light' &&
        window.matchMedia &&
        window.matchMedia('(prefers-color-scheme: dark)').matches)
    var root = document.documentElement
    root.classList.remove('light', 'dark')
    if (pref === 'light' || pref === 'dark') {
      root.classList.add(pref)
    }
    var meta = document.querySelector('meta[name="theme-color"]')
    if (meta) meta.setAttribute('content', dark ? '#0a0a0a' : '#ffffff')
  } catch (_) {
    // Ignore storage access errors in restricted browsers.
  }
})()
