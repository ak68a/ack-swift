// VC package — W3C Verifiable Credentials for agent attestations.
//
// Public API:
//   - createCredential(_:) -> W3CCredential
//   - createPresentation(holder:credentials:...) -> W3CPresentation
//   - signCredential(_:keypair:) -> String (JWT)
//   - verifyCredential(_:publicKey:algorithm:trustedIssuers:) -> W3CCredential
//   - isExpired(_:) -> Bool
//
// Types:
//   - W3CCredential, W3CPresentation, CredentialIssuer, CredentialSubject
//   - CredentialStatus, AnyClaim, CreateCredentialParams, VCError
