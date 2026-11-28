import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// Vercel build: static SPA only. The scan API is served by the Node functions
// in `api/`, so the Cloudflare plugin (and the Worker bundle) is left out.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: [{ find: /^@\//, replacement: '/src/' }] },
  build: { outDir: 'dist-vercel', emptyOutDir: true },
})
