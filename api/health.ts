// Vercel Edge function for the health check.
import app from '../src/worker/index'

export const config = { runtime: 'edge' }

export default function handler(request: Request) {
  return app.fetch(request)
}
