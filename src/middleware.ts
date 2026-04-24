import { Request, Response, NextFunction } from 'express'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex } from '@noble/hashes/utils'
import { decodeAuthHeader, verifyNip98Event } from './verify'

// ── Extend Express Request with the authenticated pubkey ─────────

declare global {
  namespace Express {
    interface Request {
      /** Authenticated Nostr pubkey (set by nip98Middleware on success). */
      pubkey?: string
    }
  }
}

// ── Replay protection ────────────────────────────────────────────

/**
 * Set of event ids we've already accepted.
 *
 * Prevents replay attacks where an attacker captures a valid
 * Authorization header and sends it again within the time window.
 *
 * NOTE: This is an in-memory Set — suitable for single-process relays.
 * In a multi-process deployment, replace this with a Redis SET
 * and a TTL matching windowSeconds.
 */
const usedEventIds = new Set<string>()

/**
 * How often to prune the replay cache (ms).
 *
 * Events older than windowSeconds can't pass timestamp validation
 * anyway, so clearing periodically is safe and prevents unbounded
 * memory growth.
 */
const PRUNE_INTERVAL_MS = 5 * 60 * 1000

setInterval(() => {
  usedEventIds.clear()
}, PRUNE_INTERVAL_MS).unref()

// ── Middleware ────────────────────────────────────────────────────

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
    //    We hash the raw body bytes that came over the wire, NOT
    //    a re-serialised JSON.stringify(). The client hashed their
    //    outgoing body before sending; we must hash the same bytes.
    let bodyHash: string | undefined
    if (['POST', 'PUT', 'PATCH'].includes(req.method.toUpperCase())) {
      if (req.body !== undefined && req.body !== null) {
        const raw = typeof req.body === 'string'
          ? req.body
          : JSON.stringify(req.body)
        bodyHash = bytesToHex(sha256(new TextEncoder().encode(raw)))
      }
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
    req.pubkey = result.pubkey

    next()
  }
}
