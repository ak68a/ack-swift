import Foundation
import Keys

/// Multicodec prefixes for supported key types
enum MulticodecPrefix {
    static let secp256k1: UInt = 0xe7
    static let ed25519: UInt = 0xed
}

/// Expected public key lengths for did:key
enum DIDKeyLength {
    static let secp256k1 = 33  // compressed
    static let ed25519 = 32
}

/// Create a did:key URI from a keypair.
///
/// The process:
/// 1. Get the public key (compressed for secp256k1, raw for Ed25519)
/// 2. Prepend the multicodec varint prefix
/// 3. Encode as multibase (base58-btc with 'z' prefix)
public func createDIDKeyUri(keypair: Keypair) throws -> DIDUri {
    let prefix: UInt
    let expectedLength: Int

    switch keypair.algorithm {
    case .secp256k1:
        prefix = MulticodecPrefix.secp256k1
        expectedLength = DIDKeyLength.secp256k1
    case .ed25519:
        prefix = MulticodecPrefix.ed25519
        expectedLength = DIDKeyLength.ed25519
    }

    let publicKey = keypair.publicKey
    guard publicKey.count == expectedLength else {
        throw DIDError.invalidKeyLength
    }

    let varintPrefix = Varint.encode(prefix)
    var prefixedKey = Data()
    prefixedKey.append(varintPrefix)
    prefixedKey.append(publicKey)

    let multibase = try Multibase.encode(prefixedKey, encoding: .base58btc)
    return try DIDUri("did:key:\(multibase)")
}

/// Check if a string is a valid did:key URI
public func isDIDKeyUri(_ string: String) -> Bool {
    guard string.hasPrefix("did:key:z") else { return false }
    let mbValue = String(string.dropFirst(9)) // after "did:key:z"
    let base58Alphabet = CharacterSet(charactersIn: "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
    return !mbValue.isEmpty && mbValue.unicodeScalars.allSatisfy { base58Alphabet.contains($0) }
}

/// Resolve a did:key URI back to its public key bytes and algorithm.
///
/// The process:
/// 1. Strip the "did:key:" prefix
/// 2. Decode multibase (base58-btc)
/// 3. Decode varint prefix to identify the curve
/// 4. Extract the raw public key bytes
public func resolveDIDKey(_ didUri: String) throws -> (publicKey: Data, algorithm: KeypairAlgorithm) {
    guard isDIDKeyUri(didUri) else {
        throw DIDError.invalidDIDUri
    }

    let multibase = String(didUri.dropFirst(8)) // after "did:key:"
    let decoded = try Multibase.decode(multibase)

    let (codecValue, bytesRead) = try Varint.decode(decoded)
    let publicKey = decoded.subdata(in: bytesRead..<decoded.count)

    switch codecValue {
    case MulticodecPrefix.secp256k1:
        guard publicKey.count == DIDKeyLength.secp256k1 else {
            throw DIDError.invalidKeyLength
        }
        return (publicKey, .secp256k1)

    case MulticodecPrefix.ed25519:
        guard publicKey.count == DIDKeyLength.ed25519 else {
            throw DIDError.invalidKeyLength
        }
        return (publicKey, .ed25519)

    default:
        throw DIDError.unsupportedCurve
    }
}

/// Create a DID Document for a did:key URI.
///
/// Generates a minimal DID Document with a Multikey verification method.
public func createDIDKeyDocument(keypair: Keypair) throws -> DIDDocument {
    let didUri = try createDIDKeyUri(keypair: keypair)
    let did = didUri.value

    // Multibase-encode the public key with multicodec prefix for the verification method
    let prefix: UInt = keypair.algorithm == .secp256k1
        ? MulticodecPrefix.secp256k1
        : MulticodecPrefix.ed25519
    var prefixedKey = Varint.encode(prefix)
    prefixedKey.append(keypair.publicKey)
    let publicKeyMultibase = try Multibase.encode(prefixedKey, encoding: .base58btc)

    let vmId = "\(did)#\(didUri.identifier)"
    let vm = VerificationMethod(
        id: vmId,
        type: "Multikey",
        controller: did,
        publicKeyMultibase: publicKeyMultibase
    )

    return DIDDocument(
        context: .multiple([
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1",
        ]),
        id: did,
        verificationMethod: [vm],
        authentication: [vmId],
        assertionMethod: [vmId]
    )
}
