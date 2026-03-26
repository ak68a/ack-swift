# ACK-Swift

Native Swift SDK for the [Agent Commerce Kit](https://github.com/agentcommercekit/ack) — verifiable identity and automated payments for AI agents on iOS and macOS.

## What This Enables

ACK-Swift gives iOS and macOS apps the same agent commerce capabilities as the TypeScript SDK:

- **Agent identity** — Generate cryptographic keypairs (Ed25519, secp256k1), create W3C Decentralized Identifiers (`did:key`), and produce DID Documents
- **Verifiable Credentials** — Issue and verify W3C Verifiable Credentials signed as JWTs, with expiration and trusted issuer checks
- **Ownership proofs** — Create ControllerCredentials that attest "this agent is controlled by this entity"
- **Payment flows** — Sign payment request tokens, issue payment receipt credentials, and verify receipts with trusted issuer validation
- **Cross-platform interop** — Signatures and DIDs produced by the Swift SDK are wire-compatible with the TypeScript implementation, verified by golden test vectors

An AI agent running on an iPhone can prove its identity, verify other agents' credentials, and issue or receive payment receipts — all with cryptographic guarantees that interoperate with server-side TypeScript agents.

## Packages

| Package | Description |
|---------|-------------|
| **Keys** | Keypair generation, signing, and verification (Ed25519 + secp256k1). Multiple encoding formats: hex, base58, JWK, multibase. |
| **JWT** | JWT signing and verification with ES256K and EdDSA. Expiration, not-before, audience, and issuer validation. |
| **DID** | `did:key` creation and resolution. DID Document model with Multikey verification methods. Varint/multicodec encoding. |
| **VC** | W3C Verifiable Credential and Presentation models. Create, sign, and verify credentials as JWTs. Expiration and trusted issuer checks. |
| **Identity** | ACK-ID protocol. ControllerCredential creation and type guards for proving agent ownership chains. |
| **Payment** | ACK-Pay protocol. Payment request tokens (JWT), payment receipt credentials (VC), and receipt verification. |
| **AgentCommerceKit** | Umbrella library that re-exports all packages. |

### Dependency Graph

```
AgentCommerceKit
├── Identity  → DID, VC
├── Payment   → DID, JWT, VC
├── VC        → DID, JWT
├── DID       → Keys
├── JWT       → Keys
└── Keys      (leaf — swift-crypto, swift-secp256k1, BigInt)
```

## Installation

Add ACK-Swift to your project via Swift Package Manager:

```swift
dependencies: [
    .package(url: "https://github.com/ak68a/ack-swift.git", from: "0.1.0")
]
```

Then import the umbrella library or individual packages:

```swift
import AgentCommerceKit  // everything

// or individual packages
import Keys
import JWT
import DID
import VC
import Identity
import Payment
```

## Quick Start

### Create an Agent Identity

```swift
import Keys
import DID

// Generate a keypair
let keypair = try await generateKeypair(algorithm: .ed25519)

// Create a DID
let did = try createDIDKeyUri(keypair: keypair)
print(did.value) // "did:key:z6Mk..."

// Resolve it back
let (publicKey, algorithm) = try resolveDIDKey(did.value)
```

### Issue a Verifiable Credential

```swift
import VC

let credential = createCredential(CreateCredentialParams(
    type: ["AgentCapabilityCredential"],
    issuer: issuerDid.value,
    subject: agentDid.value,
    claims: ["capability": AnyClaim("payments")]
))

// Sign as JWT
let jwt = try signCredential(credential, keypair: issuerKeypair)

// Verify
let verified = try verifyCredential(
    jwt, publicKey: issuerKeypair.publicKey, algorithm: .ed25519
)
```

### Prove Agent Ownership

```swift
import Identity

let controllerCred = createControllerCredential(
    CreateControllerCredentialParams(
        subject: agentDid.value,
        controller: ownerDid.value
    )
)

let jwt = try signCredential(controllerCred, keypair: ownerKeypair)
```

### Payment Flow

```swift
import Payment

// Merchant creates a payment request
let request = PaymentRequest(
    id: "order-123",
    paymentOptions: [
        PaymentOption(
            id: "opt-1", amount: "1000", decimals: 2,
            currency: "USD", recipient: merchantDid.value
        )
    ]
)
let (_, token) = try createSignedPaymentRequest(
    request, issuerDid: merchantDid.value, keypair: merchantKeypair
)

// After payment, issue a receipt
let receipt = createPaymentReceipt(
    paymentRequestToken: token,
    paymentOptionId: "opt-1",
    issuerDid: receiptServiceDid.value,
    payerDid: buyerDid.value
)
let receiptJwt = try signPaymentReceipt(receipt, keypair: receiptServiceKeypair)
```

## Requirements

- Swift 6.1+
- iOS 15+ / macOS 12+

## Testing

```sh
swift test
```

83 tests across all packages, including cross-platform interop vectors verified against the TypeScript implementation.

## Related

- [Agent Commerce Kit (TypeScript)](https://github.com/agentcommercekit/ack) — the reference implementation
- [ACK Documentation](https://www.agentcommercekit.com) — protocol specs and guides
