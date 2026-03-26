import Foundation
import Keys

/// Decoded JWT with verified signature
public struct VerifiedJWT: Sendable {
    public let header: JWSHeader
    public let claims: JWTClaims
    public let jwt: String
}

/// Options for JWT verification
public struct JWTVerifyOptions: Sendable {
    /// Expected issuer — if set, verification fails when iss doesn't match
    public var issuer: String?
    /// Expected audience — if set, verification fails when aud doesn't contain it
    public var audience: String?
    /// Current time override for testing (Unix timestamp in seconds)
    public var currentTime: Int?
    /// Clock skew tolerance in seconds (default: 60)
    public var clockSkew: Int

    public init(
        issuer: String? = nil,
        audience: String? = nil,
        currentTime: Int? = nil,
        clockSkew: Int = 60
    ) {
        self.issuer = issuer
        self.audience = audience
        self.currentTime = currentTime
        self.clockSkew = clockSkew
    }
}

/// Decode a JWT string into its three parts without verifying the signature
public func decodeJWT(_ jwt: String) throws -> (header: JWSHeader, claims: JWTClaims, signatureData: Data, signingInput: String) {
    let parts = jwt.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3 else {
        throw JWTError.invalidFormat
    }

    let headerB64 = String(parts[0])
    let payloadB64 = String(parts[1])
    let signatureB64 = String(parts[2])

    guard let headerData = headerB64.base64urlDecoded else {
        throw JWTError.invalidHeader
    }
    guard let payloadData = payloadB64.base64urlDecoded else {
        throw JWTError.invalidPayload
    }
    guard let signatureData = signatureB64.base64urlDecoded else {
        throw JWTError.invalidSignature
    }

    let decoder = JSONDecoder()
    let header = try decoder.decode(JWSHeader.self, from: headerData)
    let claims = try decoder.decode(JWTClaims.self, from: payloadData)

    return (header, claims, signatureData, "\(headerB64).\(payloadB64)")
}

/// Verify a JWT string against a public key
public func verifyJWT(
    _ jwt: String,
    publicKey: Data,
    algorithm: KeypairAlgorithm,
    options: JWTVerifyOptions = JWTVerifyOptions()
) throws -> VerifiedJWT {
    let (header, claims, signatureData, signingInput) = try decodeJWT(jwt)

    // Check algorithm matches
    let expectedAlg = keypairAlgorithmToJWT(algorithm)
    guard header.alg == expectedAlg.rawValue else {
        throw JWTError.unsupportedAlgorithm
    }

    // Verify signature
    guard let signingData = signingInput.data(using: .utf8) else {
        throw JWTError.invalidFormat
    }

    let valid: Bool
    switch algorithm {
    case .secp256k1:
        valid = try verifySecp256k1(signature: signatureData, message: signingData, publicKey: publicKey)
    case .ed25519:
        valid = try verifyEd25519(signature: signatureData, message: signingData, publicKey: publicKey)
    }

    guard valid else {
        throw JWTError.invalidSignature
    }

    // Validate time-based claims
    let now = options.currentTime ?? Int(Date().timeIntervalSince1970)

    if let exp = claims.exp {
        guard now < exp + options.clockSkew else {
            throw JWTError.tokenExpired
        }
    }

    if let nbf = claims.nbf {
        guard now >= nbf - options.clockSkew else {
            throw JWTError.tokenNotYetValid
        }
    }

    // Validate issuer
    if let expectedIssuer = options.issuer {
        guard claims.iss == expectedIssuer else {
            throw JWTError.invalidPayload
        }
    }

    // Validate audience
    if let expectedAudience = options.audience {
        guard let aud = claims.aud, aud.contains(expectedAudience) else {
            throw JWTError.invalidPayload
        }
    }

    return VerifiedJWT(header: header, claims: claims, jwt: jwt)
}
