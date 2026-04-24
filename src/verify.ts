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

const HEX_RE = /^[0-9a-f]+$/

/**
 * Validate that a string is lowercase hex of the expected byte-length.
 */
function isValidHex(value: string, bytes: number): boolean {
  return value.length === bytes * 2 && HEX_RE.test(value)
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
  // 0. Field format validation
  if (!isValidHex(event.pubkey, 32)) {
    return { ok: false, reason: 'Invalid pubkey: must be 64-char lowercase hex' }
  }
  if (!isValidHex(event.id, 32)) {
    return { ok: false, reason: 'Invalid event id: must be 64-char lowercase hex' }
  }
  if (!isValidHex(event.sig, 64)) {
    return { ok: false, reason: 'Invalid signature: must be 128-char lowercase hex' }
  }

  // 1. Kind check
  if (event.kind !== 27235) {
    return { ok: false, reason: `Invalid event kind: expected 27235, got ${event.kind}` }
  }

  // NIP-98: "The content SHOULD be empty."
  // We don't reject non-empty content because the spec uses SHOULD, not MUST.
  // Clients that set content are technically non-conformant but not malicious.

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
  //    NIP-98 requires the payload tag when a body is present.
  const payloadTag = getTagValue(event, 'payload')
  if (bodyHash) {
    if (!payloadTag) {
      return { ok: false, reason: 'Missing "payload" tag for request with body' }
    }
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
 * Type guard: verify that a parsed JSON value has the shape of a Nostr event.
 *
 * We check every field required for verification so that downstream code
 * can safely access properties without risking a TypeError on malicious input.
 */
function isEventShaped(v: unknown): v is Nip98Event {
  if (typeof v !== 'object' || v === null) return false
  const o = v as Record<string, unknown>

  return (
    typeof o.id === 'string' &&
    typeof o.pubkey === 'string' &&
    typeof o.created_at === 'number' &&
    typeof o.kind === 'number' &&
    typeof o.content === 'string' &&
    typeof o.sig === 'string' &&
    Array.isArray(o.tags)
  )
}

/**
 * Decode the base64-encoded NIP-98 event from the Authorization header.
 *
 * Expected format: "Nostr <base64>"
 */
export function decodeAuthHeader(header: string): Nip98Event | null {
  // Split on the first space only — the base64 portion is everything after.
  const spaceIdx = header.indexOf(' ')
  if (spaceIdx === -1) return null

  const scheme = header.slice(0, spaceIdx)
  const token = header.slice(spaceIdx + 1)
  if (scheme !== 'Nostr' || !token) {
    return null
  }

  try {
    const json = Buffer.from(token, 'base64').toString('utf-8')
    const parsed: unknown = JSON.parse(json)
    return isEventShaped(parsed) ? parsed : null
  } catch {
    return null
  }
}

