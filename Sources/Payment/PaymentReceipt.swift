import Foundation
import Keys
import JWT
import DID
import VC

/// Create an unsigned payment receipt credential.
///
/// A PaymentReceiptCredential attests that a payment was made
/// for a specific payment request and option.
public func createPaymentReceipt(
    paymentRequestToken: String,
    paymentOptionId: String,
    issuerDid: String,
    payerDid: String,
    expirationDate: Date? = nil,
    metadata: [String: AnyClaim]? = nil
) -> W3CCredential {
    var claims: [String: AnyClaim] = [
        "paymentRequestToken": AnyClaim(paymentRequestToken),
        "paymentOptionId": AnyClaim(paymentOptionId),
    ]
    if let metadata {
        claims["metadata"] = AnyClaim(metadata.mapValues { $0 })
    }

    return createCredential(CreateCredentialParams(
        type: ["PaymentReceiptCredential"],
        issuer: issuerDid,
        subject: payerDid,
        claims: claims,
        expirationDate: expirationDate
    ))
}

/// Check if a credential is a PaymentReceiptCredential
public func isPaymentReceiptCredential(_ credential: W3CCredential) -> Bool {
    credential.type.contains("PaymentReceiptCredential") &&
    credential.credentialSubject.claims["paymentRequestToken"] != nil &&
    credential.credentialSubject.claims["paymentOptionId"] != nil
}

/// Sign a payment receipt as a JWT
public func signPaymentReceipt(
    _ receipt: W3CCredential,
    keypair: Keypair
) throws -> String {
    try signCredential(receipt, keypair: keypair)
}

/// Verify a signed payment receipt JWT
public func verifyPaymentReceipt(
    _ jwt: String,
    publicKey: Data,
    algorithm: KeypairAlgorithm,
    trustedIssuers: [String]? = nil
) throws -> W3CCredential {
    let credential = try verifyCredential(
        jwt, publicKey: publicKey, algorithm: algorithm,
        trustedIssuers: trustedIssuers
    )

    guard isPaymentReceiptCredential(credential) else {
        throw PaymentError.invalidReceipt
    }

    return credential
}
