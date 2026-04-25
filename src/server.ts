import express from 'express'
import { nip98Middleware } from './middleware'

const PORT = 3939
const BASE_URL = `http://localhost:${PORT}`

const app = express()
app.set('json spaces', 2)
app.use(express.json({
  // Capture raw body for NIP-98 payload hash verification
  verify: (req, _res, buf) => {
    ;(req as any).rawBody = buf
  },
}))

// Public routes

app.get('/', (_req, res) => {
  res.json({
    name: 'NIP-98 Auth Middleware Demo',
    description: 'Protected routes require a NIP-98 Authorization header',
    routes: {
      'GET /':                     'This info page (public)',
      'GET /api/admin/stats':      'Protected — requires NIP-98 auth',
      'POST /api/admin/settings':  'Protected — requires NIP-98 auth + payload hash',
    },
  })
})

// Protected routes (NIP-98 required)

app.use('/api/admin', nip98Middleware({ baseUrl: BASE_URL }))

app.get('/api/admin/stats', (req, res) => {
  res.json({
    message: 'Authenticated successfully',
    pubkey: req.pubkey,
    stats: {
      connectedClients: 42,
      eventsStored: 128_456,
      uptimeHours: 720,
    },
  })
})

app.post('/api/admin/settings', (req, res) => {
  res.json({
    message: 'Settings updated',
    pubkey: req.pubkey,
    received: req.body,
  })
})

app.listen(PORT, () => {
  console.log(`NIP-98 auth server listening on ${BASE_URL}`)
  console.log(`Routes:`)
  console.log(`  GET  /                    (public)`)
  console.log(`  GET  /api/admin/stats     (protected)`)
  console.log(`  POST /api/admin/settings  (protected)`)
})
