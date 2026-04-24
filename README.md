# NIP-98 HTTP Auth Middleware

> Summer of Bitcoin 2026 — Competency Test for **Enterprise Provisioning & Access Engine** (Nostream)

A standalone TypeScript implementation of [NIP-98](https://github.com/nostr-protocol/nips/blob/master/98.md) HTTP Auth as Express middleware. Parses the `Authorization: Nostr <base64>` header, decodes the kind 27235 event, and verifies the Schnorr signature against the request URL/method.

## What It Does

```
Client                                Server
  │                                     │
  │  GET /api/admin/stats               │
  │  Authorization: Nostr <base64>  ──► │
  │                                     │  1. Decode base64 → JSON event
  │                                     │  2. Verify kind === 27235
  │                                     │  3. Check created_at within ±60s
  │                                     │  4. Match "u" tag against request URL
  │                                     │  5. Match "method" tag against HTTP method
  │                                     │  6. Verify event id = SHA-256(canonical)
  │                                     │  7. Verify Schnorr signature
  │                                     │  8. Check for replay (same event id)
  │                                     │
  │  ◄── 200 OK { pubkey: "abc..." }    │   (all checks passed)
  │  ◄── 401 Unauthorized { error }     │   (any check failed)
```

## Quick Start

```bash
# Install dependencies
npm install

# Run unit tests (30 test cases)
npm test

# Start the demo server
npm run server

# In another terminal — send authenticated requests
npm run test-client
```

## Project Structure

```
src/
├── verify.ts          Core NIP-98 verification logic (Schnorr, timestamps, URL/method matching)
├── middleware.ts       Express middleware wrapper (replay protection, body hashing)
├── server.ts           Demo server with public and protected routes
└── test-client.ts      Generates real keypairs, signs events, fires requests

test/
└── middleware.test.ts  30 unit tests covering all verification checks + edge cases
```

## Security Checks Implemented

| # | Check | What it prevents |
|---|---|---|
| 1 | `kind === 27235` | Using a random Nostr event as auth |
| 2 | `created_at` within ±60s | Replaying old captured headers |
| 3 | `"u"` tag matches request URL | Using auth signed for a different endpoint |
| 4 | `"method"` tag matches HTTP method | Using a GET auth for a POST request |
| 5 | Event id = SHA-256(canonical) | Tampering with event fields after signing |
| 6 | Valid Schnorr signature | Forging events with someone else's pubkey |
| 7 | Event id not previously seen | Replay attacks within the time window |
| 8 | `"payload"` hash matches body (POST/PUT) | Swapping the request body after signing |
| 9 | `created_at` is a non-negative integer | Malformed timestamps (NaN/float bypass) |
| 10 | Tag elements are arrays of strings | Type-confusion attacks via malformed tags |

## Dependencies

Only three production dependencies — all from Nostream's existing stack:

| Package | Purpose |
|---|---|
| `express` | HTTP server framework |
| `@noble/curves` | Schnorr signature verification (secp256k1) |
| `@noble/hashes` | SHA-256 hashing |

> **Note:** Nostream currently uses `@noble/secp256k1` v1.7.1 — the predecessor to `@noble/curves`. Both packages are authored by Paul Miller and use the same underlying math. In the actual Nostream integration, imports would use `secp256k1.schnorr.verify()` instead.

The server captures raw body bytes via Express's `verify` callback so payload hashes match what the client signed regardless of JSON formatting.

## Test Client Output

```
  NIP-98 Auth Test Client
  ──────────────────────
  Generated keypair:
    pubkey: 3bf0c63...

  ── Test 1: GET /api/admin/stats without auth
     Status: 401

  ── Test 2: GET /api/admin/stats with valid NIP-98 auth
     Status: 200

  ── Test 3: POST /api/admin/settings with valid NIP-98 auth + payload
     Status: 200

  ── Test 4: Replay attack — reuse the GET event from Test 2
     Status: 401

  ── Test 5: Auth signed for wrong URL
     Status: 401

  ── Results: 5/5 tests passed
  ✅ All tests passed!
```

## How This Relates to the Proposal

This middleware is a standalone proof-of-concept for **Phase 4 (NIP-98 Admin API)** of my Summer of Bitcoin proposal. In the actual Nostream implementation, this same verification logic will protect admin routes like:

- `GET /api/admin/members` — list relay members and their tiers
- `POST /api/admin/tiers` — create/update membership tiers
- `PUT /api/admin/config` — hot-reload relay configuration

## Author

**Anshuman Singh** — [@Anshumancanrock](https://github.com/Anshumancanrock)

## License

MIT
