import { schnorr } from '@noble/curves/secp256k1'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex } from '@noble/hashes/utils'
import http from 'http'

const SERVER_URL = 'http://localhost:3939'

function generateKeypair() {
  const privKey = schnorr.utils.randomPrivateKey()
  const pubKey = bytesToHex(schnorr.getPublicKey(privKey))
  return { privKey, pubKey }
}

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

  const serialised = JSON.stringify([0, event.pubkey, event.created_at, event.kind, event.tags, event.content])
  const id = bytesToHex(sha256(new TextEncoder().encode(serialised)))
  const sig = bytesToHex(schnorr.sign(id, privKey))

  return { ...event, id, sig }
}

function encodeAuthHeader(event: object): string {
  return 'Nostr ' + Buffer.from(JSON.stringify(event)).toString('base64')
}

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

async function main() {
  const { privKey, pubKey } = generateKeypair()

  console.log(`\ngenerated keypair: ${pubKey}\n`)

  // Test 1: no auth
  console.log('test 1: GET /api/admin/stats (no auth)')
  const r1 = await request('GET', `${SERVER_URL}/api/admin/stats`, {})
  console.log(`  -> ${r1.status} ${r1.data}\n`)

  // Test 2: valid GET with NIP-98
  console.log('test 2: GET /api/admin/stats (valid NIP-98 auth)')
  const getUrl = `${SERVER_URL}/api/admin/stats`
  const getEvent = createNip98Event(privKey, pubKey, getUrl, 'GET')
  const r2 = await request('GET', getUrl, {
    Authorization: encodeAuthHeader(getEvent),
  })
  console.log(`  -> ${r2.status} ${r2.data}\n`)

  // Test 3: valid POST with payload hash
  console.log('test 3: POST /api/admin/settings (valid NIP-98 auth + payload hash)')
  const postUrl = `${SERVER_URL}/api/admin/settings`
  const postBody = JSON.stringify({ maxEventSize: 65536 })
  const postBodyHash = bytesToHex(sha256(new TextEncoder().encode(postBody)))
  const postEvent = createNip98Event(privKey, pubKey, postUrl, 'POST', postBodyHash)
  const r3 = await request('POST', postUrl, {
    Authorization: encodeAuthHeader(postEvent),
  }, postBody)
  console.log(`  -> ${r3.status} ${r3.data}\n`)

  // Test 4: replay attack
  console.log('test 4: replay attack (reuse GET event from test 2)')
  const r4 = await request('GET', getUrl, {
    Authorization: encodeAuthHeader(getEvent),
  })
  console.log(`  -> ${r4.status} ${r4.data}\n`)

  // Test 5: wrong URL
  console.log('test 5: auth signed for wrong URL')
  const wrongUrlEvent = createNip98Event(privKey, pubKey, 'http://localhost:3939/wrong', 'GET')
  const r5 = await request('GET', getUrl, {
    Authorization: encodeAuthHeader(wrongUrlEvent),
  })
  console.log(`  -> ${r5.status} ${r5.data}\n`)

  // Summary
  const results = [r1.status === 401, r2.status === 200, r3.status === 200, r4.status === 401, r5.status === 401]
  const passed = results.filter(Boolean).length
  console.log(`${passed}/${results.length} passed`)
  if (passed < results.length) process.exit(1)
}

main().catch((err) => {
  console.error('could not connect to server — is it running? (npm run server)')
  console.error(err.message)
  process.exit(1)
})
