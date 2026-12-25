/// <reference types="vitest" />
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Dev server proxies the backend. Override when :8080 is taken on the host
// (e.g. a Docker/colima port forwarder), e.g. scripts/dev-local.sh does:
//   VITE_API_TARGET=http://127.0.0.1:8090 npm run dev
const apiTarget = process.env.VITE_API_TARGET ?? 'http://localhost:8080'
const wsTarget = process.env.VITE_WS_TARGET ?? apiTarget.replace(/^http/, 'ws')

// Vite 5.4 rejects requests whose Host header is not allow-listed. LAN mode
// (scripts/dev-local.sh LAN=1) sets VITE_ALLOWED_HOSTS=true so the dev server
// answers on http://<lan-ip>:5173 from another device.
const allowedHosts =
  process.env.VITE_ALLOWED_HOSTS === 'true' || process.env.VITE_ALLOWED_HOSTS === '*'
    ? true
    : (process.env.VITE_ALLOWED_HOSTS?.split(',')
        .map((h) => h.trim())
        .filter(Boolean) ?? ['.monkeycode-ai.online'])

export default defineConfig({
  plugins: [react()],
  server: {
    host: '0.0.0.0',
    port: 5173,
    allowedHosts,
    proxy: {
      // Long operations (a 10-minute exec, a big download) must not be cut by
      // the dev proxy; 0 disables http-proxy's per-request timeouts.
      '/api': {
        target: apiTarget,
        changeOrigin: true,
        timeout: 0,
        proxyTimeout: 0,
      },
      '/ws': {
        target: wsTarget,
        ws: true,
        timeout: 0,
        proxyTimeout: 0,
      },
    },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: './src/test/setup.ts',
    css: false,
  },
})
