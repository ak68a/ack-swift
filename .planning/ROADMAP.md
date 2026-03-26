# ack-swift Roadmap

Swift SDK for Agent Commerce Kit (iOS/macOS). Currently only Keys package is implemented.

**Repo**: `ak68a/ack-swift`
**Location**: `/Users/vayu/Documents/Dev/projects/agentcommercekit/ack-swift`

---

## Phase 1: Unblock Build — DONE

| # | Task | Effort | Status |
|---|------|--------|--------|
| 1.1 | Add stub source/test dirs for unimplemented targets so Package.swift resolves | Small | DONE ✓ |
| 1.2 | Remove 4 debug print() calls in Ed25519.swift and JWK.swift | Small | DONE ✓ |
| 1.3 | Remove dead commented-out cross-algorithm validation code | Small | DONE ✓ |

---

## Phase 2: JWT Package — DONE

| # | Task | Effort | Status |
|---|------|--------|--------|
| 2.1 | JWT header/payload models (JWSHeader, JWTClaims) | Medium | DONE ✓ |
| 2.2 | JWT signing with ES256K + EdDSA using existing Keys package | Large | DONE ✓ |
| 2.3 | JWT verification + expiry/nbf validation | Medium | DONE ✓ |
| 2.4 | JWT tests — round-trip sign/verify, expired tokens, invalid signatures | Medium | DONE ✓ |
| 2.5 | Cross-platform interop tests (Swift ↔ TypeScript golden vectors) | Medium | DONE ✓ |

**Note**: Fixed secp256k1 signature format (internal → compact r||s) for cross-platform interop.

---

## Phase 3: DID Package — DONE

| # | Task | Effort | Status |
|---|------|--------|--------|
| 3.1 | did:key creation from keypairs (multicodec encoding) | Large | DONE ✓ |
| 3.2 | did:key resolution (decode multicodec → public key) | Medium | DONE ✓ |
| 3.3 | DID Document model + serialization | Medium | DONE ✓ |
| 3.4 | DID tests + interop vectors | Medium | DONE ✓ |

**Note**: Includes varint encoding, cross-platform interop vectors matching TypeScript did:key URIs.

---

## Phase 4: Verifiable Credentials — DONE

| # | Task | Effort | Status |
|---|------|--------|--------|
| 4.1 | W3C VC data model (VerifiableCredential, VerifiablePresentation) | Large | DONE ✓ |
| 4.2 | VC issuance — sign credentials as JWTs | Medium | DONE ✓ |
| 4.3 | VC verification — validate signatures, expiration, issuer trust | Medium | DONE ✓ |
| 4.4 | VC tests | Medium | DONE ✓ |

**Note**: Revocation (bitstring status lists) deferred — requires HTTP fetching infrastructure.

---

## Phase 5: ACK-ID

| # | Task | Effort | Status |
|---|------|--------|--------|
| 5.1 | ControllerCredential model + issuance | Medium | TODO |
| 5.2 | A2A integration (agent-to-agent identity verification) | Medium | TODO |
| 5.3 | ACK-ID tests | Medium | TODO |

**Total Phase 5 effort**: ~8-12 hours. Depends on: all above

---

## Phase 6: ACK-Pay

| # | Task | Effort | Status |
|---|------|--------|--------|
| 6.1 | Payment request model + signing | Medium | TODO |
| 6.2 | Payment receipt verification | Medium | TODO |
| 6.3 | ACK-Pay tests | Medium | TODO |

**Total Phase 6 effort**: ~8-12 hours. Depends on: all above

---

## Key Context

- **Package dependency order**: Keys (done) → JWT → DID → VC → ACK-ID → ACK-Pay
- **Total effort for full parity**: ~100-150 hours
- **Quick wins in Phase 1** are trivial and should be done first
- **TypeScript repo is the reference** — port patterns, not re-invent
- **Keys package structure** is well-done and sets the pattern for remaining packages
