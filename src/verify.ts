import { schnorr } from '@noble/curves/secp256k1'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex } from '@noble/hashes/utils'

/**
 * A NIP-98 HTTP Auth event (kind 27235).
 *
 * The client signs this event and sends it base64-encoded
 * in the `Authorization: Nostr <base64>` header.
 */
export interface Nip98Event {
  id: string
  pubkey: string
  created_at: number
  kind: number
  tags: string[][]
  content: string
  sig: string
}

export interface VerificationResult {
  ok: boolean
  pubkey?: string
  reason?: string
}

/**
 * Serialise a Nostr event into the canonical JSON array used for
 * id/signature computation (NIP-01).
 *
 *   [0, pubkey, created_at, kind, tags, content]
 */
function serialiseEvent(event: Nip98Event): string {
  return JSON.stringify([
    0,
    event.pubkey,
    event.created_at,
    event.kind,
    event.tags,
    event.content,
  ])
}

/**
 * Compute the SHA-256 event id from the canonical serialisation.
 */
function computeEventId(event: Nip98Event): string {
  const serialised = serialiseEvent(event)
  const hash = sha256(new TextEncoder().encode(serialised))
  return bytesToHex(hash)
}

/**
 * Extract a tag value from the event's tag array.
 *
 * For example, getTagValue(event, 'u') returns the URL
 * from the ["u", "https://..."] tag.
 */
function getTagValue(event: Nip98Event, tagName: string): string | undefined {
  const tag = event.tags.find((t) => t[0] === tagName)
  return tag ? tag[1] : undefined
}

/**
 * Verify a NIP-98 event against the incoming HTTP request.
 *
 * Checks (in order):
 *   1. Event kind must be 27235
 *   2. created_at must be within ±windowSeconds of now
 *   3. The "u" tag must match the request URL
 *   4. The "method" tag must match the request method
 *   5. The event id must match the canonical hash
 *   6. The Schnorr signature must be valid
 *   7. (Optional) For POST/PUT/PATCH, the "payload" tag must match
 *      the SHA-256 of the request body
 *
 * @param event      The decoded NIP-98 event
 * @param url        The full URL the client is requesting
 * @param method     The HTTP method (GET, POST, etc.)
 * @param bodyHash   SHA-256 hex of the request body (for POST/PUT/PATCH)
 * @param windowSeconds  Max age of the event in seconds (default 60)
 */
export function verifyNip98Event(
  event: Nip98Event,
  url: string,
  method: string,
  bodyHash?: string,
  windowSeconds = 60,
): VerificationResult {
  // 1. Kind check
  if (event.kind !== 27235) {
    return { ok: false, reason: `Invalid event kind: expected 27235, got ${event.kind}` }
  }

  // 2. Timestamp freshness
  const now = Math.floor(Date.now() / 1000)
  const diff = Math.abs(now - event.created_at)
  if (diff > windowSeconds) {
    return { ok: false, reason: `Event expired: ${diff}s old (max ${windowSeconds}s)` }
  }

  // 3. URL match
  const eventUrl = getTagValue(event, 'u')
  if (!eventUrl) {
    return { ok: false, reason: 'Missing "u" tag' }
  }
  if (eventUrl !== url) {
    return { ok: false, reason: `URL mismatch: event has "${eventUrl}", request is "${url}"` }
  }

  // 4. Method match
  const eventMethod = getTagValue(event, 'method')
  if (!eventMethod) {
    return { ok: false, reason: 'Missing "method" tag' }
  }
  if (eventMethod.toUpperCase() !== method.toUpperCase()) {
    return {
      ok: false,
      reason: `Method mismatch: event has "${eventMethod}", request is "${method}"`,
    }
  }

  // 5. Event id integrity
  const expectedId = computeEventId(event)
  if (expectedId !== event.id) {
    return { ok: false, reason: 'Event id does not match hash of canonical serialisation' }
  }

  // 6. Schnorr signature verification
  try {
    const validSig = schnorr.verify(event.sig, event.id, event.pubkey)
    if (!validSig) {
      return { ok: false, reason: 'Invalid Schnorr signature' }
    }
  } catch {
    return { ok: false, reason: 'Signature verification threw an error' }
  }

  // 7. Payload hash (for POST/PUT/PATCH bodies)
  const payloadTag = getTagValue(event, 'payload')
  if (payloadTag && bodyHash) {
    if (payloadTag !== bodyHash) {
      return {
        ok: false,
        reason: `Payload hash mismatch: event has "${payloadTag}", body hash is "${bodyHash}"`,
      }
    }
  }

  return { ok: true, pubkey: event.pubkey }
}

/**
 * Decode the base64-encoded NIP-98 event from the Authorization header.
 *
 * Expected format: "Nostr <base64>"
 */
export function decodeAuthHeader(header: string): Nip98Event | null {
  const parts = header.split(' ')
  if (parts.length !== 2 || parts[0] !== 'Nostr') {
    return null
  }

  try {
    const json = Buffer.from(parts[1], 'base64').toString('utf-8')
    return JSON.parse(json) as Nip98Event
  } catch {
    return null
  }
}
