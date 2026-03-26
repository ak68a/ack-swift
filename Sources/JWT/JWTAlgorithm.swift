import Foundation
import Keys

/// Supported JWT signing algorithms
public enum JWTAlgorithm: String, Sendable {
    case es256k = "ES256K"
    case edDSA = "EdDSA"
}

/// Map a keypair algorithm to its JWT signing algorithm
public func keypairAlgorithmToJWT(_ algorithm: KeypairAlgorithm) -> JWTAlgorithm {
    switch algorithm {
    case .secp256k1: return .es256k
    case .ed25519: return .edDSA
    }
}

/// Map a JWT algorithm to its keypair algorithm
public func jwtAlgorithmToKeypair(_ algorithm: JWTAlgorithm) -> KeypairAlgorithm {
    switch algorithm {
    case .es256k: return .secp256k1
    case .edDSA: return .ed25519
    }
}
