// Vercel Edge function. The scan logic is the same Hono app the Cloudflare
// Worker runs; Vercel calls this Web-standard fetch handler directly.
import app from '../src/worker/index'

export const config = { runtime: 'edge' }

export default function handler(request: Request) {
  return app.fetch(request)
}
