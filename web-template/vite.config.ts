import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vitest/config'

const pkg = JSON.parse(
  fs.readFileSync(path.resolve(import.meta.dirname, 'package.json'), 'utf8'),
) as { version: string }

/** Stamps a deterministic build hash into dist/sw.js so every deploy rotates the shell cache. */
function swVersionPlugin(): Plugin {
  return {
    name: 'foundry-sw-version',
    apply: 'build',
    closeBundle() {
      const distDir = path.resolve(import.meta.dirname, 'dist')
      const swPath = path.join(distDir, 'sw.js')
      if (!fs.existsSync(swPath)) return

      const hash = crypto.createHash('sha256')
      hash.update(pkg.version)

      const assetsDir = path.join(distDir, 'assets')
      if (fs.existsSync(assetsDir)) {
        for (const name of fs.readdirSync(assetsDir).sort()) {
          hash.update(name)
        }
      }
      for (const rel of [
        'index.html',
        'theme-init.js',
        'manifest.webmanifest',
      ]) {
        const p = path.join(distDir, rel)
        if (fs.existsSync(p)) hash.update(fs.readFileSync(p))
      }

      const version = hash.digest('hex').slice(0, 12)
      const source = fs.readFileSync(swPath, 'utf8')
      if (!source.includes('__FOUNDRY_SW_VERSION__')) {
        throw new Error('sw.js is missing __FOUNDRY_SW_VERSION__ placeholder')
      }
      fs.writeFileSync(
        swPath,
        source.replaceAll('__FOUNDRY_SW_VERSION__', version),
      )
    },
  }
}

const backend = 'http://127.0.0.1:8080'

export default defineConfig({
  define: { __APP_VERSION__: JSON.stringify(pkg.version) },
  plugins: [react(), tailwindcss(), swVersionPlugin()],
  resolve: {
    alias: { '@': path.resolve(import.meta.dirname, 'src') },
  },
  build: {
    // Safari 15.8+ compatibility without downgrading React/Vite.
    target: ['es2020', 'safari15'],
  },
  server: {
    proxy: { '/api': backend, '/healthz': backend },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
  },
})
