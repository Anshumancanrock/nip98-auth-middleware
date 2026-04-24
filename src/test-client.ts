import { schnorr } from '@noble/curves/secp256k1'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex } from '@noble/hashes/utils'
import http from 'http'

const SERVER_URL = 'http://localhost:3939'

// ── Helpers ──────────────────────────────────────────────────────

/** Generate a random Nostr keypair. */
function generateKeypair() {
  const privKey = schnorr.utils.randomPrivateKey()
  const pubKey = bytesToHex(schnorr.getPublicKey(privKey))
  return { privKey, pubKey }
}

/** Build and sign a NIP-98 event (kind 27235). */
function createNip98Event(
  privKey: Uint8Array,
  pubKey: string,
  url: string,
  method: string,
  bodyHash?: string,
) {
  const tags: string[][] = [
    ['u', url],
    ['method', method],
  ]
  if (bodyHash) {
    tags.push(['payload', bodyHash])
  }

  const event = {
    pubkey: pubKey,
    created_at: Math.floor(Date.now() / 1000),
    kind: 27235,
    tags,
    content: '',
  }

  // Canonical serialisation → SHA-256 → event id
  const serialised = JSON.stringify([0, event.pubkey, event.created_at, event.kind, event.tags, event.content])
  const id = bytesToHex(sha256(new TextEncoder().encode(serialised)))

  // Schnorr signature over the event id
  const sig = bytesToHex(schnorr.sign(id, privKey))

  return { ...event, id, sig }
}

/** Base64-encode the event for the Authorization header. */
function encodeAuthHeader(event: object): string {
  return 'Nostr ' + Buffer.from(JSON.stringify(event)).toString('base64')
}

/** Simple HTTP request helper that returns a promise. */
function request(
  method: string,
  url: string,
  headers: Record<string, string>,
  body?: string,
): Promise<{ status: number; data: string }> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url)
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: parsed.pathname + parsed.search,
        method,
        headers: {
          ...headers,
          ...(body ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body).toString() } : {}),
        },
      },
      (res) => {
        let data = ''
        res.on('data', (chunk) => (data += chunk))
        res.on('end', () => resolve({ status: res.statusCode ?? 0, data }))
      },
    )
    req.on('error', reject)
    if (body) req.write(body)
    req.end()
  })
}

// ── Main ─────────────────────────────────────────────────────────

async function main() {
  const { privKey, pubKey } = generateKeypair()

  console.log('\n  NIP-98 Auth Test Client')
  console.log('  ──────────────────────')
  console.log(`  Generated keypair:`)
  console.log(`    pubkey: ${pubKey}`)
  console.log()

  // ── Test 1: GET without auth (should fail) ───────────────────
  console.log('  ── Test 1: GET /api/admin/stats without auth')
  const r1 = await request('GET', `${SERVER_URL}/api/admin/stats`, {})
  console.log(`     Status: ${r1.status}`)
  console.log(`     Body:   ${r1.data}`)
  console.log()

  // ── Test 2: GET with valid NIP-98 auth ────────────────────────
  console.log('  ── Test 2: GET /api/admin/stats with valid NIP-98 auth')
  const getUrl = `${SERVER_URL}/api/admin/stats`
  const getEvent = createNip98Event(privKey, pubKey, getUrl, 'GET')
  const r2 = await request('GET', getUrl, {
    Authorization: encodeAuthHeader(getEvent),
  })
  console.log(`     Status: ${r2.status}`)
  console.log(`     Body:   ${r2.data}`)
  console.log()

  // ── Test 3: POST with valid NIP-98 auth + payload hash ────────
  console.log('  ── Test 3: POST /api/admin/settings with valid NIP-98 auth + payload')
  const postUrl = `${SERVER_URL}/api/admin/settings`
  const postBody = JSON.stringify({ maxEventSize: 65536 })
  const postBodyHash = bytesToHex(sha256(new TextEncoder().encode(postBody)))
  const postEvent = createNip98Event(privKey, pubKey, postUrl, 'POST', postBodyHash)
  const r3 = await request('POST', postUrl, {
    Authorization: encodeAuthHeader(postEvent),
  }, postBody)
  console.log(`     Status: ${r3.status}`)
  console.log(`     Body:   ${r3.data}`)
  console.log()

  // ── Test 4: Replay attack (reuse same event) ─────────────────
  console.log('  ── Test 4: Replay attack — reuse the GET event from Test 2')
  const r4 = await request('GET', getUrl, {
    Authorization: encodeAuthHeader(getEvent),
  })
  console.log(`     Status: ${r4.status}`)
  console.log(`     Body:   ${r4.data}`)
  console.log()

  // ── Test 5: Wrong URL ─────────────────────────────────────────
  console.log('  ── Test 5: Auth signed for wrong URL')
  const wrongUrlEvent = createNip98Event(privKey, pubKey, 'http://localhost:3939/wrong', 'GET')
  const r5 = await request('GET', getUrl, {
    Authorization: encodeAuthHeader(wrongUrlEvent),
  })
  console.log(`     Status: ${r5.status}`)
  console.log(`     Body:   ${r5.data}`)
  console.log()

  // ── Summary ───────────────────────────────────────────────────
  const passed = [
    r1.status === 401,
    r2.status === 200,
    r3.status === 200,
    r4.status === 401,
    r5.status === 401,
  ]
  const total = passed.length
  const ok = passed.filter(Boolean).length
  console.log(`  ── Results: ${ok}/${total} tests passed`)
  if (ok === total) {
    console.log('  ✅ All tests passed!\n')
  } else {
    console.log('  ❌ Some tests failed.\n')
    process.exit(1)
  }
}

main().catch((err) => {
  console.error('  ❌ Could not connect to server. Is it running? (npm run server)\n')
  console.error(err.message)
  process.exit(1)
})
