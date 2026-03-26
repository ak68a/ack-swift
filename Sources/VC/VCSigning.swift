import Foundation
import Keys
import JWT
import DID

/// Sign a W3C Verifiable Credential as a JWT.
///
/// The JWT payload encodes the credential per the did-jwt-vc convention:
/// - `iss`: issuer DID
/// - `sub`: credential subject ID
/// - `vc`: the W3C credential object
/// - `iat`: issuance timestamp
/// - `exp`: expiration timestamp (if present)
/// - `jti`: credential ID (if present)
public func signCredential(
    _ credential: W3CCredential,
    keypair: Keypair
) throws -> String {
    let issuerDid = credential.issuer.id

    // Build JWT claims
    var iat: Int? = nil
    if let date = parseISO8601(credential.issuanceDate) {
        iat = Int(date.timeIntervalSince1970)
    }

    var exp: Int? = nil
    if let expDate = credential.expirationDate, let date = parseISO8601(expDate) {
        exp = Int(date.timeIntervalSince1970)
    }

    // Encode the VC as a custom claim
    let encoder = JSONEncoder()
    encoder.outputFormatting = .sortedKeys
    let vcData = try encoder.encode(credential)
    guard let vcJson = try JSONSerialization.jsonObject(with: vcData) as? [String: Any] else {
        throw VCError.signingFailed
    }

    let vcClaim = jsonToAnyCodable(vcJson)

    var customClaims: [String: JWT.AnyCodable] = [
        "vc": vcClaim,
    ]
    if let jti = credential.id {
        customClaims["jti"] = JWT.AnyCodable(jti)
    }

    let claims = JWTClaims(
        iss: issuerDid,
        sub: credential.credentialSubject.id,
        exp: exp,
        iat: iat,
        customClaims: customClaims
    )

    return try signJWT(claims: claims, keypair: keypair)
}

/// Verify a credential JWT and return the decoded credential.
///
/// Checks: signature validity, expiration, and optionally issuer trust.
public func verifyCredential(
    _ jwt: String,
    publicKey: Data,
    algorithm: KeypairAlgorithm,
    trustedIssuers: [String]? = nil
) throws -> W3CCredential {
    // Verify JWT signature and time claims
    let verified: VerifiedJWT
    do {
        verified = try verifyJWT(jwt, publicKey: publicKey, algorithm: algorithm)
    } catch JWTError.tokenExpired {
        throw VCError.credentialExpired
    }

    // Extract the VC from custom claims
    guard let vcClaim = verified.claims.customClaims?["vc"],
          let vcDict = vcClaim.value as? [String: JWT.AnyCodable] else {
        throw VCError.invalidCredential
    }

    // Re-encode the VC claim to JSON and decode as W3CCredential
    let encoder = JSONEncoder()
    encoder.outputFormatting = .sortedKeys
    let vcData = try encoder.encode(vcDict)
    let credential = try JSONDecoder().decode(W3CCredential.self, from: vcData)

    // Check expiration from the credential itself
    if isExpired(credential) {
        throw VCError.credentialExpired
    }

    // Check trusted issuers
    if let trusted = trustedIssuers {
        guard trusted.contains(credential.issuer.id) else {
            throw VCError.untrustedIssuer
        }
    }

    return credential
}

/// Check if a credential has expired
public func isExpired(_ credential: W3CCredential) -> Bool {
    guard let expStr = credential.expirationDate,
          let expDate = parseISO8601(expStr) else {
        return false
    }
    return Date() > expDate
}

// MARK: - Helpers

private func parseISO8601(_ string: String) -> Date? {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let date = formatter.date(from: string) { return date }
    // Try without fractional seconds
    formatter.formatOptions = [.withInternetDateTime]
    return formatter.date(from: string)
}

private func jsonToAnyCodable(_ json: Any) -> JWT.AnyCodable {
    switch json {
    case let str as String:
        return JWT.AnyCodable(str)
    case let num as NSNumber:
        if CFBooleanGetTypeID() == CFGetTypeID(num) {
            return JWT.AnyCodable(num.boolValue)
        }
        if num.doubleValue == Double(num.intValue) {
            return JWT.AnyCodable(num.intValue)
        }
        return JWT.AnyCodable(num.doubleValue)
    case let arr as [Any]:
        return JWT.AnyCodable(arr.map { jsonToAnyCodable($0) })
    case let dict as [String: Any]:
        return JWT.AnyCodable(dict.mapValues { jsonToAnyCodable($0) })
    default:
        return JWT.AnyCodable("")
    }
}
