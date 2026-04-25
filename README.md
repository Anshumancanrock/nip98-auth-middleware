# NIP-98 HTTP Auth Middleware

> Competency test for the **Enterprise Provisioning & Access Engine** project — Summer of Bitcoin 2026

Standalone TypeScript middleware that verifies [NIP-98](https://github.com/nostr-protocol/nips/blob/master/98.md) HTTP Auth headers. Decodes the base64 event, checks kind/timestamp/URL/method, verifies the Schnorr signature, and rejects replays.

## Setup

```bash
npm install
npm test          # 30 tests
npm run server    # starts demo on :3939
npm run test-client  # hits the server with real signed events
```

## How it works

Client sends `Authorization: Nostr <base64>` → middleware decodes the kind 27235 event → runs through these checks in order:

1. pubkey/id/sig are valid hex (cheap, fails fast)
2. `kind === 27235`
3. `created_at` within ±60s (handles clock skew in both directions)
4. `u` tag matches the request URL
5. `method` tag matches the HTTP method (case-insensitive)
6. Event id = SHA-256 of the NIP-01 canonical serialisation
7. Schnorr signature is valid
8. Event id hasn't been seen before (replay protection)
9. `payload` tag matches SHA-256 of the request body (POST/PUT/PATCH only)

If everything passes, `req.pubkey` is set and `next()` is called. Otherwise it returns 401.

## Files

```
src/verify.ts        - all the verification logic, no framework deps
src/middleware.ts     - Express wrapper, replay cache, body hashing
src/server.ts        - demo server with public + protected routes
src/test-client.ts   - generates keypairs, signs events, sends requests
src/generate-curl.ts - generates curl commands for manual testing
test/middleware.test.ts - 30 tests
```

## Replay protection

Uses a `Map<string, number>` — event id → expiration timestamp. Events are cached until `created_at + windowSeconds` passes, then pruned every 60s. This avoids the boundary-window bug you'd get from blindly clearing a Set on an interval.

For multi-process deployments, swap with Redis + TTL key.

## Dependencies

Just `express`, `@noble/curves`, and `@noble/hashes` — same `@noble` family Nostream already uses. Nostream has `@noble/secp256k1` v1.7.1 (the older package), so in the real integration the import would be `secp256k1.schnorr.verify()` instead of `schnorr.verify()`. Same math, different package name.

The server uses Express's `verify` callback to capture raw body bytes so the payload hash matches what the client actually signed, regardless of how Express reformats the JSON.

## Tests

```
$ npm test

PASS test/middleware.test.ts
  verifyNip98Event
    ✓ accepts a valid NIP-98 event
    ✓ rejects wrong event kind
    ✓ rejects expired events
    ✓ rejects URL mismatch
    ✓ rejects method mismatch
    ✓ rejects missing "u" tag
    ✓ rejects missing "method" tag
    ✓ rejects tampered event id
    ✓ rejects invalid signature
    ✓ rejects payload hash mismatch for POST body
    ✓ accepts valid POST with correct payload hash
    ✓ rejects malformed pubkey (not valid hex)
    ✓ rejects short event id
    ✓ rejects POST with body but missing payload tag
    ✓ accepts event with created_at slightly in the future (clock skew)
    ✓ rejects event with created_at too far in the future
    ✓ rejects signature from a different keypair (cross-key forgery)
    ✓ rejects non-integer created_at
    ✓ rejects negative created_at
    ✓ matches method case-insensitively
    ✓ accepts GET without payload tag even when no body hash provided
    ✓ rejects truncated signature
  decodeAuthHeader
    ✓ decodes a valid Nostr base64 header
    ✓ returns null for missing "Nostr" prefix
    ✓ returns null for invalid base64
    ✓ returns null for empty header
    ✓ returns null for valid base64 JSON missing required fields
    ✓ returns null for event with non-string tag elements
    ✓ returns null for lowercase "nostr" scheme
    ✓ returns null for tags that are not arrays

Tests: 30 passed, 30 total
```

## Local Nostream setup

I run Nostream locally with `docker compose up -d` — Postgres, Redis, migrations, and the relay all come up. NIP-11 endpoint confirms it:

```
$ curl -s -H "Accept: application/nostr+json" http://localhost:8008

{"name":"nostream.your-domain.com","supported_nips":[1,2,4,9,11,12,15,16,20,22,28,33,40],"version":"2.1.0","limitation":{"auth_required":false,"payment_required":false}}
```

I've been using this setup for all my Nostream contributions — [10 merged PRs](https://github.com/cameri/nostream/pulls?q=is%3Apr+author%3AAnshumancanrock+is%3Amerged) so far.

## Context

This is the standalone proof-of-concept for Phase 4 of my proposal. In the actual Nostream integration, this verification logic protects admin routes (`/api/admin/members`, `/api/admin/tiers`, `/api/admin/config`).

## License

MIT
