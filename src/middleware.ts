import { Request, Response, NextFunction } from 'express'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex } from '@noble/hashes/utils'
import { decodeAuthHeader, verifyNip98Event } from './verify'

// ── Extend Express Request with the authenticated pubkey ─────────

declare global {
  namespace Express {
    interface Request {
      pubkey?: string
      rawBody?: Buffer
    }
  }
}

// ── Replay protection ────────────────────────────────────────────

// In-memory replay cache: event_id -> expiration_timestamp_ms
// For multi-process setups, swap with Redis + TTL.
const usedEventIds = new Map<string, number>()

const PRUNE_INTERVAL_MS = 60 * 1000

setInterval(() => {
  const now = Date.now()
  for (const [id, expiresAt] of usedEventIds.entries()) {
    if (now >= expiresAt) {
      usedEventIds.delete(id)
    }
  }
}, PRUNE_INTERVAL_MS).unref()

// ── Middleware ────────────────────────────────────────────────────

export interface Nip98MiddlewareOptions {
  windowSeconds?: number // default: 60
  baseUrl: string
}

/** NIP-98 auth middleware. Sets req.pubkey on success, returns 401 on failure. */
export function nip98Middleware(options: Nip98MiddlewareOptions) {
  const { windowSeconds = 60, baseUrl } = options
  const normalizedBase = baseUrl.replace(/\/+$/, '')

  return (req: Request, res: Response, next: NextFunction): void => {
    const authHeader = req.headers.authorization
    if (!authHeader) {
      res.status(401).json({ error: 'Missing Authorization header' })
      return
    }

    const event = decodeAuthHeader(authHeader)
    if (!event) {
      res.status(401).json({ error: 'Malformed NIP-98 event: could not decode base64' })
      return
    }

    if (usedEventIds.has(event.id)) {
      res.status(401).json({ error: 'Replay rejected: this event has already been used' })
      return
    }

    const fullUrl = `${normalizedBase}${req.originalUrl}`

    let bodyHash: string | undefined
    if (['POST', 'PUT', 'PATCH'].includes(req.method.toUpperCase())) {
      if (req.rawBody && req.rawBody.length > 0) {
        bodyHash = bytesToHex(sha256(req.rawBody))
      } else if (req.body !== undefined && req.body !== null) {
        const raw = typeof req.body === 'string'
          ? req.body
          : JSON.stringify(req.body)
        bodyHash = bytesToHex(sha256(new TextEncoder().encode(raw)))
      }
    }

    const result = verifyNip98Event(event, fullUrl, req.method, bodyHash, windowSeconds)

    if (!result.ok) {
      res.status(401).json({ error: result.reason })
      return
    }

    // Cache the event id until it naturally expires out of the time window
    const expirationMs = (event.created_at + windowSeconds) * 1000
    usedEventIds.set(event.id, expirationMs)

    req.pubkey = result.pubkey

    next()
  }
}
