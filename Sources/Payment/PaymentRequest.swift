import Foundation
import Keys
import JWT

/// Create a signed payment request JWT token.
///
/// The JWT payload contains the full payment request.
/// - `iss`: the merchant/payee DID
/// - `sub`: the payment request ID
public func createPaymentRequestToken(
    _ paymentRequest: PaymentRequest,
    keypair: Keypair
) throws -> String {
    let encoder = JSONEncoder()
    encoder.outputFormatting = .sortedKeys
    let data = try encoder.encode(paymentRequest)
    guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw PaymentError.invalidRequest
    }

    var customClaims: [String: JWT.AnyCodable] = [:]
    for (key, value) in json {
        customClaims[key] = jsonToPaymentAnyCodable(value)
    }

    let claims = JWTClaims(
        iss: "did:key:payment-issuer",
        sub: paymentRequest.id,
        customClaims: customClaims
    )

    return try signJWT(claims: claims, keypair: keypair)
}

/// Create a signed payment request token with a specific issuer DID.
public func createSignedPaymentRequest(
    _ paymentRequest: PaymentRequest,
    issuerDid: String,
    keypair: Keypair
) throws -> (paymentRequest: PaymentRequest, token: String) {
    let encoder = JSONEncoder()
    encoder.outputFormatting = .sortedKeys
    let data = try encoder.encode(paymentRequest)
    guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw PaymentError.invalidRequest
    }

    var customClaims: [String: JWT.AnyCodable] = [:]
    for (key, value) in json {
        customClaims[key] = jsonToPaymentAnyCodable(value)
    }

    let claims = JWTClaims(
        iss: issuerDid,
        sub: paymentRequest.id,
        customClaims: customClaims
    )

    let token = try signJWT(claims: claims, keypair: keypair)
    return (paymentRequest, token)
}

// MARK: - Helpers

private func jsonToPaymentAnyCodable(_ json: Any) -> JWT.AnyCodable {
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
        return JWT.AnyCodable(arr.map { jsonToPaymentAnyCodable($0) })
    case let dict as [String: Any]:
        return JWT.AnyCodable(dict.mapValues { jsonToPaymentAnyCodable($0) })
    default:
        return JWT.AnyCodable("")
    }
}
