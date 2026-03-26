# ack-swift Roadmap

Swift SDK for Agent Commerce Kit (iOS/macOS). All 6 core packages implemented.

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

## Phase 5: ACK-ID — DONE

| # | Task | Effort | Status |
|---|------|--------|--------|
| 5.1 | ControllerCredential model + issuance | Medium | DONE ✓ |
| 5.2 | A2A integration (agent-to-agent identity verification) | Medium | DEFERRED |
| 5.3 | ACK-ID tests | Medium | DONE ✓ |

**Note**: A2A integration deferred — requires @a2a-js/sdk equivalent for Swift.

---

## Phase 6: ACK-Pay — DONE

| # | Task | Effort | Status |
|---|------|--------|--------|
| 6.1 | Payment request model + signing | Medium | DONE ✓ |
| 6.2 | Payment receipt verification | Medium | DONE ✓ |
| 6.3 | ACK-Pay tests | Medium | DONE ✓ |

---

## Deferred Work

Items deferred from the initial implementation that should be addressed for full TypeScript parity:

### High Priority
- **Bitstring revocation (VC)** — Check credential revocation against status list credentials. Requires HTTP client to fetch status list URLs and bitstring decoding. Blocks production use of long-lived credentials.
- **did:web support (DID)** — Resolve `did:web` URIs by fetching `/.well-known/did.json`. Requires HTTP client. Important for interop with server-side agents.
- **DID resolver protocol (DID)** — Pluggable resolver interface matching TypeScript's `Resolvable`. Currently verification requires passing public keys directly; a resolver would enable verification from DID URIs alone.

### Medium Priority
- **A2A identity verification (ACK-ID)** — Agent-to-agent challenge/response authentication using JWT-signed messages with nonces. Requires a Swift A2A SDK equivalent or message format definition.
- **did:pkh support (DID)** — Create/resolve `did:pkh` URIs from blockchain addresses (EVM, Solana). Requires CAIP-10 account ID support.
- **Cross-platform interop vectors (VC, ACK-ID, ACK-Pay)** — Golden test vectors for credential signing matching TypeScript output.
- **VerifiablePresentation signing** — Sign/verify presentations wrapping multiple credentials.

### Lower Priority
- **Claim verifier strategy (VC)** — Pluggable `ClaimVerifier` protocol for custom credential subject validation per type.
- **AgentCard service endpoints (ACK-ID)** — Helper for A2A agent discovery via DID service endpoints.
- **Payment request expiry validation (ACK-Pay)** — Verify `expiresAt` field on payment request tokens.
- **Schema validation (all packages)** — Runtime validation of incoming data against expected shapes (equivalent of valibot/zod schemas in TS).

---

## Key Context

- **Package dependency order**: Keys → JWT → DID → VC → ACK-ID → ACK-Pay
- **All 6 phases complete** — 83 tests passing across the full stack
- **TypeScript repo is the reference** — port patterns, not re-invent
- **Cross-platform interop verified** for Keys (signature format), JWT (golden vectors), and DID (did:key URIs)
