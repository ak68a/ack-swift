# ACK-Swift Work Plan

Current focus: **Phase 2 — JWT Package**

Reference implementation: `ack/packages/jwt/` (TypeScript)

---

## Phase 2: JWT Package

Build JWT signing and verification on top of the existing Keys package. Port patterns from the TypeScript implementation.

### 2.1 JWT Header & Payload Models

- `JWSHeader` struct: `alg`, `typ`, `kid` fields
- `JWTClaims` struct: `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti` + extensible custom claims
- JSON encoding/decoding with `Codable`
- Reference: `ack/packages/jwt/src/types.ts`

### 2.2 JWT Signing

- Sign with ES256K (secp256k1) using existing `Keys.Secp256k1`
- Sign with EdDSA (Ed25519) using existing `Keys.Ed25519`
- Produce compact serialization: `header.payload.signature`
- Base64url encoding for all segments
- Reference: `ack/packages/jwt/src/sign.ts`

### 2.3 JWT Verification

- Decode compact JWT string into header + payload + signature
- Verify signature against public key (ES256K and EdDSA)
- Validate `exp` (reject expired), `nbf` (reject not-yet-valid)
- Return decoded claims on success, typed error on failure
- Reference: `ack/packages/jwt/src/verify.ts`

### 2.4 Tests

- Round-trip: generate keypair, sign JWT, verify JWT
- Expired token rejection
- Not-yet-valid token rejection
- Invalid signature rejection
- Tampered payload detection
- Both ES256K and EdDSA paths

### 2.5 Cross-Platform Interop

- Generate golden test vectors from the TypeScript JWT package
- Sign in TypeScript, verify in Swift (and vice versa)
- Ensures the two implementations are wire-compatible

---

## How to Start

1. Read the TypeScript JWT source at `ack/packages/jwt/src/`
2. Read the existing Keys package at `ack-swift/Sources/Keys/` for patterns
3. Implement models first (2.1), then signing (2.2), then verification (2.3)
4. Tests after each step, not at the end

## After Phase 2

Phase 3 (DID) depends on JWT. See ROADMAP.md for the full sequence.
