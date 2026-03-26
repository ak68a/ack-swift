// JWT package — signing and verification with ES256K (secp256k1) and EdDSA (Ed25519).
//
// Public API:
//   - signJWT(claims:keypair:) -> String
//   - verifyJWT(_:publicKey:algorithm:options:) -> VerifiedJWT
//   - decodeJWT(_:) -> (header, claims, signatureData, signingInput)
//
// Types:
//   - JWSHeader, JWTClaims, JWTAudience, JWTAlgorithm, JWTError
//   - VerifiedJWT, JWTVerifyOptions, AnyCodable
