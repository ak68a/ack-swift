# ack-swift Roadmap

Swift SDK for Agent Commerce Kit (iOS/macOS). Currently only Keys package is implemented.

**Repo**: `ak68a/ack-swift`
**Location**: `/Users/vayu/Documents/Dev/projects/agentcommercekit/ack-swift`

---

## Phase 1: Unblock Build ← START HERE

| # | Task | Effort | Status |
|---|------|--------|--------|
| 1.1 | Fix Package.swift — `AgentCommerceKit` target expects dirs that don't exist. Add `.path("Sources/Keys")` or remove stub targets | Small (15min) | TODO |
| 1.2 | Remove debug `print()` — 3 in Ed25519.swift (lines 118, 119, 126), 1 in JWK.swift (line 182) | Small (10min) | TODO |
| 1.3 | Fix cross-algorithm validation TODO — secp256k1.swift line 155 has commented validation | Small (20min) | TODO |

---

## Phase 2: JWT Package

| # | Task | Effort | Status |
|---|------|--------|--------|
| 2.1 | JWT header/payload models (JWSHeader, JWTClaims) | Medium | TODO |
| 2.2 | JWT signing with ES256K + EdDSA using existing Keys package | Large | TODO |
| 2.3 | JWT verification + expiry/nbf validation | Medium | TODO |
| 2.4 | JWT tests — round-trip sign/verify, expired tokens, invalid signatures | Medium | TODO |
| 2.5 | Cross-platform interop tests (Swift ↔ TypeScript golden vectors) | Medium | TODO |

**Total Phase 2 effort**: ~12-16 hours

---

## Phase 3: DID Package

| # | Task | Effort | Status |
|---|------|--------|--------|
| 3.1 | did:key creation from keypairs (multicodec encoding) | Large | TODO |
| 3.2 | did:key resolution (decode multicodec → public key) | Medium | TODO |
| 3.3 | DID Document model + serialization | Medium | TODO |
| 3.4 | DID tests + interop vectors | Medium | TODO |

**Total Phase 3 effort**: ~14-18 hours. Depends on: Keys, JWT

---

## Phase 4: Verifiable Credentials

| # | Task | Effort | Status |
|---|------|--------|--------|
| 4.1 | W3C VC data model (VerifiableCredential, VerifiablePresentation) | Large | TODO |
| 4.2 | VC issuance — sign credentials as JWTs | Medium | TODO |
| 4.3 | VC verification — validate signatures, check revocation status | Medium | TODO |
| 4.4 | VC tests + interop vectors | Medium | TODO |

**Total Phase 4 effort**: ~16-20 hours. Depends on: Keys, JWT, DID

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
