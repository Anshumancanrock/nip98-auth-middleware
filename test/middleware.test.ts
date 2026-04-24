import { schnorr } from '@noble/curves/secp256k1'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex } from '@noble/hashes/utils'
import { verifyNip98Event, decodeAuthHeader, Nip98Event } from '../src/verify'

// ── Helpers ──────────────────────────────────────────────────────

function generateKeypair() {
  const privKey = schnorr.utils.randomPrivateKey()
  const pubKey = bytesToHex(schnorr.getPublicKey(privKey))
  return { privKey, pubKey }
}

function createSignedEvent(
  privKey: Uint8Array,
  pubKey: string,
  overrides: Partial<Omit<Nip98Event, 'id' | 'sig'>> = {},
): Nip98Event {
  const event = {
    pubkey: overrides.pubkey ?? pubKey,
    created_at: overrides.created_at ?? Math.floor(Date.now() / 1000),
    kind: overrides.kind ?? 27235,
    tags: overrides.tags ?? [
      ['u', 'http://localhost:3000/api/admin/stats'],
      ['method', 'GET'],
    ],
    content: overrides.content ?? '',
  }

  const serialised = JSON.stringify([
    0, event.pubkey, event.created_at, event.kind, event.tags, event.content,
  ])
  const id = bytesToHex(sha256(new TextEncoder().encode(serialised)))
  const sig = bytesToHex(schnorr.sign(id, privKey))

  return { ...event, id, sig }
}

// ── Tests ────────────────────────────────────────────────────────

describe('verifyNip98Event', () => {
  const { privKey, pubKey } = generateKeypair()
  const url = 'http://localhost:3000/api/admin/stats'
  const method = 'GET'

  it('accepts a valid NIP-98 event', () => {
    const event = createSignedEvent(privKey, pubKey)
    const result = verifyNip98Event(event, url, method)

    expect(result.ok).toBe(true)
    expect(result.pubkey).toBe(pubKey)
  })

  it('rejects wrong event kind', () => {
    const event = createSignedEvent(privKey, pubKey, { kind: 1 })
    const result = verifyNip98Event(event, url, method)

    expect(result.ok).toBe(false)
    expect(result.reason).toContain('Invalid event kind')
  })

  it('rejects expired events', () => {
    const twoMinutesAgo = Math.floor(Date.now() / 1000) - 120
    const event = createSignedEvent(privKey, pubKey, { created_at: twoMinutesAgo })
    const result = verifyNip98Event(event, url, method, undefined, 60)

    expect(result.ok).toBe(false)
    expect(result.reason).toContain('expired')
  })

  it('rejects URL mismatch', () => {
    const event = createSignedEvent(privKey, pubKey, {
      tags: [
        ['u', 'http://localhost:3000/wrong-url'],
        ['method', 'GET'],
      ],
    })
    const result = verifyNip98Event(event, url, method)

    expect(result.ok).toBe(false)
    expect(result.reason).toContain('URL mismatch')
  })

  it('rejects method mismatch', () => {
    const event = createSignedEvent(privKey, pubKey, {
      tags: [
        ['u', url],
        ['method', 'POST'],
      ],
    })
    const result = verifyNip98Event(event, url, method)

    expect(result.ok).toBe(false)
    expect(result.reason).toContain('Method mismatch')
  })

  it('rejects missing "u" tag', () => {
    const event = createSignedEvent(privKey, pubKey, {
      tags: [['method', 'GET']],
    })
    const result = verifyNip98Event(event, url, method)

    expect(result.ok).toBe(false)
    expect(result.reason).toContain('Missing "u" tag')
  })

  it('rejects missing "method" tag', () => {
    const event = createSignedEvent(privKey, pubKey, {
      tags: [['u', url]],
    })
    const result = verifyNip98Event(event, url, method)

    expect(result.ok).toBe(false)
    expect(result.reason).toContain('Missing "method" tag')
  })

  it('rejects tampered event id', () => {
    const event = createSignedEvent(privKey, pubKey)
    event.id = 'a'.repeat(64)  // fake id
    const result = verifyNip98Event(event, url, method)

    expect(result.ok).toBe(false)
    expect(result.reason).toContain('id does not match')
  })

  it('rejects invalid signature', () => {
    const event = createSignedEvent(privKey, pubKey)
    event.sig = 'b'.repeat(128)  // fake signature
    const result = verifyNip98Event(event, url, method)

    expect(result.ok).toBe(false)
    // could be "Invalid Schnorr signature" or "Signature verification threw an error"
    expect(result.reason).toContain('ignature')
  })

  it('rejects payload hash mismatch for POST body', () => {
    const body = JSON.stringify({ key: 'value' })
    const correctHash = bytesToHex(sha256(new TextEncoder().encode(body)))
    const wrongHash = 'c'.repeat(64)

    const event = createSignedEvent(privKey, pubKey, {
      tags: [
        ['u', url],
        ['method', 'POST'],
        ['payload', wrongHash],
      ],
    })
    const result = verifyNip98Event(event, url, 'POST', correctHash)

    expect(result.ok).toBe(false)
    expect(result.reason).toContain('Payload hash mismatch')
  })

  it('accepts valid POST with correct payload hash', () => {
    const body = JSON.stringify({ key: 'value' })
    const bodyHash = bytesToHex(sha256(new TextEncoder().encode(body)))

    const event = createSignedEvent(privKey, pubKey, {
      tags: [
        ['u', url],
        ['method', 'POST'],
        ['payload', bodyHash],
      ],
    })
    const result = verifyNip98Event(event, url, 'POST', bodyHash)

    expect(result.ok).toBe(true)
    expect(result.pubkey).toBe(pubKey)
  })

  it('rejects malformed pubkey (not valid hex)', () => {
    const event = createSignedEvent(privKey, pubKey)
    event.pubkey = 'ZZZZ' + event.pubkey.slice(4) // inject non-hex
    const result = verifyNip98Event(event, url, method)

    expect(result.ok).toBe(false)
    expect(result.reason).toContain('Invalid pubkey')
  })

  it('rejects short event id', () => {
    const event = createSignedEvent(privKey, pubKey)
    event.id = 'abcd' // too short
    const result = verifyNip98Event(event, url, method)

    expect(result.ok).toBe(false)
    expect(result.reason).toContain('Invalid event id')
  })

  it('rejects POST with body but missing payload tag', () => {
    const body = JSON.stringify({ key: 'value' })
    const bodyHash = bytesToHex(sha256(new TextEncoder().encode(body)))

    const event = createSignedEvent(privKey, pubKey, {
      tags: [
        ['u', url],
        ['method', 'POST'],
        // no payload tag!
      ],
    })
    const result = verifyNip98Event(event, url, 'POST', bodyHash)

    expect(result.ok).toBe(false)
    expect(result.reason).toContain('Missing "payload" tag')
  })
})

describe('decodeAuthHeader', () => {
  it('decodes a valid Nostr base64 header', () => {
    const event = {
      id: 'a'.repeat(64),
      pubkey: 'b'.repeat(64),
      created_at: 1700000000,
      kind: 27235,
      tags: [['u', 'http://example.com'], ['method', 'GET']],
      content: '',
      sig: 'c'.repeat(128),
    }
    const encoded = 'Nostr ' + Buffer.from(JSON.stringify(event)).toString('base64')

    const decoded = decodeAuthHeader(encoded)
    expect(decoded).not.toBeNull()
    expect(decoded!.kind).toBe(27235)
    expect(decoded!.pubkey).toBe('b'.repeat(64))
  })

  it('returns null for missing "Nostr" prefix', () => {
    const encoded = 'Bearer abc123'
    expect(decodeAuthHeader(encoded)).toBeNull()
  })

  it('returns null for invalid base64', () => {
    const encoded = 'Nostr !!!not-base64!!!'
    expect(decodeAuthHeader(encoded)).toBeNull()
  })

  it('returns null for empty header', () => {
    expect(decodeAuthHeader('')).toBeNull()
  })

  it('returns null for valid base64 JSON missing required fields', () => {
    // This is valid JSON but not a valid Nostr event — missing tags, sig, etc.
    const partial = { id: 'abc', kind: 27235 }
    const encoded = 'Nostr ' + Buffer.from(JSON.stringify(partial)).toString('base64')
    expect(decodeAuthHeader(encoded)).toBeNull()
  })
})
