import { schnorr } from '@noble/curves/secp256k1'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex } from '@noble/hashes/utils'

/** NIP-98 HTTP Auth event (kind 27235). */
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

function isValidHex(value: string, bytes: number): boolean {
  return value.length === bytes * 2 && HEX_RE.test(value)
}

// NIP-01 canonical form: [0, pubkey, created_at, kind, tags, content]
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

function computeEventId(event: Nip98Event): string {
  const serialised = serialiseEvent(event)
  const hash = sha256(new TextEncoder().encode(serialised))
  return bytesToHex(hash)
}

function getTagValue(event: Nip98Event, tagName: string): string | undefined {
  const tag = event.tags.find((t) => t[0] === tagName)
  return tag ? tag[1] : undefined
}

/** Verify a NIP-98 event against the request URL, method, and optional body hash. */
export function verifyNip98Event(
  event: Nip98Event,
  url: string,
  method: string,
  bodyHash?: string,
  windowSeconds = 60,
): VerificationResult {
  if (!isValidHex(event.pubkey, 32)) {
    return { ok: false, reason: 'Invalid pubkey: must be 64-char lowercase hex' }
  }
  if (!isValidHex(event.id, 32)) {
    return { ok: false, reason: 'Invalid event id: must be 64-char lowercase hex' }
  }
  if (!isValidHex(event.sig, 64)) {
    return { ok: false, reason: 'Invalid signature: must be 128-char lowercase hex' }
  }

  if (event.kind !== 27235) {
    return { ok: false, reason: `Invalid event kind: expected 27235, got ${event.kind}` }
  }

  if (!Number.isInteger(event.created_at) || event.created_at < 0) {
    return { ok: false, reason: 'Invalid created_at: must be a non-negative integer' }
  }
  const now = Math.floor(Date.now() / 1000)
  const diff = Math.abs(now - event.created_at)
  if (diff > windowSeconds) {
    return { ok: false, reason: `Event expired: ${diff}s old (max ${windowSeconds}s)` }
  }

  const eventUrl = getTagValue(event, 'u')
  if (!eventUrl) {
    return { ok: false, reason: 'Missing "u" tag' }
  }
  if (eventUrl !== url) {
    return { ok: false, reason: `URL mismatch: event has "${eventUrl}", request is "${url}"` }
  }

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

  const expectedId = computeEventId(event)
  if (expectedId !== event.id) {
    return { ok: false, reason: 'Event id does not match hash of canonical serialisation' }
  }

  try {
    const validSig = schnorr.verify(event.sig, event.id, event.pubkey)
    if (!validSig) {
      return { ok: false, reason: 'Invalid Schnorr signature' }
    }
  } catch {
    return { ok: false, reason: 'Signature verification threw an error' }
  }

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
    Array.isArray(o.tags) &&
    (o.tags as unknown[]).every(
      (t) => Array.isArray(t) && t.every((e: unknown) => typeof e === 'string'),
    )
  )
}

/** Decode the `Authorization: Nostr <base64>` header into a NIP-98 event. */
export function decodeAuthHeader(header: string): Nip98Event | null {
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

