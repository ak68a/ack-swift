import Foundation
import Keys

/// Sign a JWT with the given keypair, producing a compact serialization string
public func signJWT(
    claims: JWTClaims,
    keypair: Keypair
) throws -> String {
    let algorithm = keypairAlgorithmToJWT(keypair.algorithm)
    let header = JWSHeader(alg: algorithm)

    let encoder = JSONEncoder()
    encoder.outputFormatting = .sortedKeys

    // Encode header
    let headerData = try encoder.encode(header)
    let headerB64 = headerData.base64urlEncoded

    // Encode payload
    let payloadData = try encoder.encode(claims)
    let payloadB64 = payloadData.base64urlEncoded

    // Create signing input
    let signingInput = "\(headerB64).\(payloadB64)"
    guard let signingData = signingInput.data(using: .utf8) else {
        throw JWTError.signingFailed
    }

    // Sign
    let signature: Data
    switch keypair.algorithm {
    case .secp256k1:
        signature = try signSecp256k1(signingData, privateKey: keypair.privateKey)
    case .ed25519:
        signature = try signEd25519(signingData, privateKey: keypair.privateKey)
    }

    let signatureB64 = signature.base64urlEncoded

    return "\(headerB64).\(payloadB64).\(signatureB64)"
}
