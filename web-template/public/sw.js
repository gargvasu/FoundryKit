// FoundryKit online-first service worker (extracted from DayPlan 94deebb).
// SECURITY: never intercepts or caches /api/*, /healthz, auth callbacks, non-GET requests,
// cross-origin requests, redirects, or error responses. Application data is never stored here.
const VERSION = '__FOUNDRY_SW_VERSION__'
const CACHE_PREFIX = 'foundry-shell-'
const CACHE = `${CACHE_PREFIX}${VERSION}`
const PRECACHE = [
  '/',
  '/manifest.webmanifest',
  '/theme-init.js',
  '/favicon.svg',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
  '/icons/icon-maskable-512.png',
  '/icons/apple-touch-icon.png',
  '/icons/favicon-32.png',
]

const STATIC_FILES = new Set([
  '/manifest.webmanifest',
  '/theme-init.js',
  '/favicon.svg',
])

function isProtectedPath(pathname) {
  return (
    pathname === '/api' ||
    pathname.startsWith('/api/') ||
    pathname === '/healthz'
  )
}

function isImmutableAsset(pathname) {
  return pathname.startsWith('/assets/')
}

function isRevalidatingAsset(pathname) {
  return pathname.startsWith('/icons/') || STATIC_FILES.has(pathname)
}

function isCacheableResponse(response) {
  return response.ok && response.type === 'basic' && !response.redirected
}

function isHtmlResponse(response) {
  const ct = response.headers.get('content-type') || ''
  return ct.toLowerCase().includes('text/html')
}

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(PRECACHE)))
})

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k.startsWith(CACHE_PREFIX) && k !== CACHE)
            .map((k) => caches.delete(k)),
        ),
      )
      .then(() => self.clients.claim()),
  )
})

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    void self.skipWaiting()
  }
})

async function cacheFirst(request) {
  const cache = await caches.open(CACHE)
  const cached = await cache.match(request)
  if (cached) return cached
  try {
    const response = await fetch(request)
    if (isCacheableResponse(response)) {
      void cache.put(request, response.clone()).catch(() => {})
    }
    return response
  } catch (_) {
    return Response.error()
  }
}

async function staleWhileRevalidate(request) {
  const cache = await caches.open(CACHE)
  const cached = await cache.match(request)
  const refresh = fetch(request)
    .then((response) => {
      if (isCacheableResponse(response)) {
        void cache.put(request, response.clone()).catch(() => {})
      }
      return response
    })
    .catch(() => undefined)
  return cached || (await refresh) || Response.error()
}

async function networkFirstShell(request) {
  try {
    const response = await fetch(request)
    if (isCacheableResponse(response) && isHtmlResponse(response)) {
      const cache = await caches.open(CACHE)
      void cache.put('/', response.clone()).catch(() => {})
    }
    return response
  } catch (_) {
    const cached = await caches.match('/')
    return cached || Response.error()
  }
}

self.addEventListener('fetch', (event) => {
  const request = event.request
  if (request.method !== 'GET') return
  const url = new URL(request.url)
  if (url.origin !== self.location.origin) return
  if (isProtectedPath(url.pathname)) return

  if (request.mode === 'navigate') {
    event.respondWith(networkFirstShell(request))
  } else if (isImmutableAsset(url.pathname)) {
    event.respondWith(cacheFirst(request))
  } else if (isRevalidatingAsset(url.pathname)) {
    event.respondWith(staleWhileRevalidate(request))
  }
})
