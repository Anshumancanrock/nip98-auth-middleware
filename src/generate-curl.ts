import { schnorr } from '@noble/curves/secp256k1'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex } from '@noble/hashes/utils'

const privKey = schnorr.utils.randomPrivateKey()
const pubKey = bytesToHex(schnorr.getPublicKey(privKey))

// GET event
const getEvent: any = {
  pubkey: pubKey,
  created_at: Math.floor(Date.now() / 1000),
  kind: 27235,
  tags: [['u', 'http://localhost:3939/api/admin/stats'], ['method', 'GET']],
  content: '',
}
const getCanonical = JSON.stringify([0, getEvent.pubkey, getEvent.created_at, getEvent.kind, getEvent.tags, getEvent.content])
const getId = bytesToHex(sha256(new TextEncoder().encode(getCanonical)))
getEvent.id = getId
getEvent.sig = bytesToHex(schnorr.sign(getId, privKey))
const getToken = Buffer.from(JSON.stringify(getEvent)).toString('base64')

// POST event with payload hash
const body = JSON.stringify({ maxEventSize: 65536 })
const bodyHash = bytesToHex(sha256(new TextEncoder().encode(body)))

const postEvent: any = {
  pubkey: pubKey,
  created_at: Math.floor(Date.now() / 1000),
  kind: 27235,
  tags: [
    ['u', 'http://localhost:3939/api/admin/settings'],
    ['method', 'POST'],
    ['payload', bodyHash],
  ],
  content: '',
}
const postCanonical = JSON.stringify([0, postEvent.pubkey, postEvent.created_at, postEvent.kind, postEvent.tags, postEvent.content])
const postId = bytesToHex(sha256(new TextEncoder().encode(postCanonical)))
postEvent.id = postId
postEvent.sig = bytesToHex(schnorr.sign(postId, privKey))
const postToken = Buffer.from(JSON.stringify(postEvent)).toString('base64')

console.log(`\npubkey: ${pubKey}\n`)

console.log('1) GET with valid auth (should return 200):')
console.log(`curl -s -w "\\nHTTP %{http_code}\\n" -H "Authorization: Nostr ${getToken}" http://localhost:3939/api/admin/stats`)

console.log('\n2) POST with payload hash (should return 200):')
console.log(`   body: ${body}`)
console.log(`   sha256(body): ${bodyHash}`)
console.log(`curl -s -w "\\nHTTP %{http_code}\\n" -X POST -H "Content-Type: application/json" -H "Authorization: Nostr ${postToken}" -d '${body}' http://localhost:3939/api/admin/settings`)

console.log('\n3) replay attack — run the GET curl from step 1 again (should return 401)')
console.log('')
