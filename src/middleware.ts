import { Request, Response, NextFunction } from 'express'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex } from '@noble/hashes/utils'
import { decodeAuthHeader, verifyNip98Event } from './verify'

/**
 * Set of event ids we've already seen.
 * Prevents replay attacks where someone captures a valid
 * Authorization header and sends it again.
 */
const usedEventIds = new Set<string>()

/**
 * How often to prune expired event ids from the replay cache (ms).
 * Events older than the time window can't pass timestamp validation
 * anyway, so we can safely discard them.
 */
const PRUNE_INTERVAL_MS = 5 * 60 * 1000

// Prune the replay cache periodically so it doesn't grow forever
setInterval(() => {
  usedEventIds.clear()
}, PRUNE_INTERVAL_MS).unref()

export interface Nip98MiddlewareOptions {
  /** Max age of the NIP-98 event in seconds. Default: 60 */
  windowSeconds?: number
  /** Base URL of the server (used to reconstruct the full URL). */
  baseUrl: string
}

/**
 * Express middleware that enforces NIP-98 HTTP Authentication.
 *
 * Usage:
 *   app.use('/api/admin', nip98Middleware({ baseUrl: 'http://localhost:3000' }))
 *
 * On success, sets `req.pubkey` to the authenticated user's pubkey
 * and calls next(). On failure, returns 401 with a JSON error.
 */
export function nip98Middleware(options: Nip98MiddlewareOptions) {
  const { windowSeconds = 60, baseUrl } = options

  return (req: Request, res: Response, next: NextFunction): void => {
    // 1. Extract the Authorization header
    const authHeader = req.headers.authorization
    if (!authHeader) {
      res.status(401).json({ error: 'Missing Authorization header' })
      return
    }

    // 2. Decode the base64-encoded NIP-98 event
    const event = decodeAuthHeader(authHeader)
    if (!event) {
      res.status(401).json({ error: 'Malformed NIP-98 event: could not decode base64' })
      return
    }

    // 3. Replay protection — reject events we've seen before
    if (usedEventIds.has(event.id)) {
      res.status(401).json({ error: 'Replay rejected: this event has already been used' })
      return
    }

    // 4. Reconstruct the full URL the client is requesting
    const fullUrl = `${baseUrl}${req.originalUrl}`

    // 5. Compute body hash for POST/PUT/PATCH
    let bodyHash: string | undefined
    if (['POST', 'PUT', 'PATCH'].includes(req.method.toUpperCase()) && req.body) {
      const bodyStr = typeof req.body === 'string'
        ? req.body
        : JSON.stringify(req.body)
      const hash = sha256(new TextEncoder().encode(bodyStr))
      bodyHash = bytesToHex(hash)
    }

    // 6. Run all NIP-98 verification checks
    const result = verifyNip98Event(event, fullUrl, req.method, bodyHash, windowSeconds)

    if (!result.ok) {
      res.status(401).json({ error: result.reason })
      return
    }

    // 7. Mark this event id as used (anti-replay)
    usedEventIds.add(event.id)

    // 8. Attach the authenticated pubkey to the request
    ;(req as any).pubkey = result.pubkey

    next()
  }
}
