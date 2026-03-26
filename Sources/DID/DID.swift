// DID package — Decentralized Identifiers (W3C DIDs) for agent identity.
//
// Public API:
//   - createDIDKeyUri(keypair:) -> DIDUri
//   - resolveDIDKey(_:) -> (publicKey, algorithm)
//   - createDIDKeyDocument(keypair:) -> DIDDocument
//   - isDIDKeyUri(_:) -> Bool
//
// Types:
//   - DIDUri, DIDDocument, VerificationMethod, DIDService
//   - DIDContext, DIDController, PublicKeyJwk, DIDError
