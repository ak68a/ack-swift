import Testing
import Foundation
@testable import DID
@testable import Keys

// MARK: - Shared Helpers

private func hexToData(_ hex: String) -> Data {
    var data = Data()
    var hex = hex
    while hex.count >= 2 {
        let byte = String(hex.prefix(2))
        hex = String(hex.dropFirst(2))
        data.append(UInt8(byte, radix: 16)!)
    }
    return data
}

// MARK: - DID URI

@Suite("DID URI")
struct DIDUriTests {
    @Test("Creates valid DID URI")
    func createValid() throws {
        let uri = try DIDUri("did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw")
        #expect(uri.method == "key")
        #expect(uri.identifier == "z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw")
    }

    @Test("Rejects invalid DID URI")
    func rejectInvalid() {
        #expect(throws: DIDError.invalidDIDUri) {
            try DIDUri("not-a-did")
        }
        #expect(throws: DIDError.invalidDIDUri) {
            try DIDUri("did:only-two")
        }
    }

    @Test("Validates DID URI format")
    func validateFormat() {
        #expect(DIDUri.isValid("did:key:z6Mk..."))
        #expect(DIDUri.isValid("did:web:example.com"))
        #expect(!DIDUri.isValid("not-a-did"))
        #expect(!DIDUri.isValid("did:"))
    }
}

// MARK: - Varint

@Suite("Varint Encoding")
struct VarintTests {
    @Test("Encodes single-byte values")
    func encodeSingleByte() {
        #expect(Varint.encode(0x00) == Data([0x00]))
        #expect(Varint.encode(0x7f) == Data([0x7f]))
    }

    @Test("Encodes multi-byte values")
    func encodeMultiByte() {
        // 0x80 = 128
        #expect(Varint.encode(0x80) == Data([0x80, 0x01]))
        // 0xe7 = 231
        #expect(Varint.encode(0xe7) == Data([0xe7, 0x01]))
        // 0xed = 237
        #expect(Varint.encode(0xed) == Data([0xed, 0x01]))
    }

    @Test("Round-trips varint encoding")
    func roundTrip() throws {
        for value: UInt in [0, 1, 127, 128, 0xe7, 0xed, 0x1200, 16384, 65535] {
            let encoded = Varint.encode(value)
            let (decoded, _) = try Varint.decode(encoded)
            #expect(decoded == value, "Failed for \(value)")
        }
    }
}

// MARK: - did:key Creation

@Suite("did:key Creation")
struct DIDKeyCreationTests {
    static let privateKeyHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"

    @Test("Creates Ed25519 did:key matching TypeScript")
    func ed25519DIDKey() async throws {
        let privateKey = hexToData(Self.privateKeyHex)
        let keypair = try await generateKeypair(algorithm: .ed25519, privateKeyBytes: privateKey)
        let didUri = try createDIDKeyUri(keypair: keypair)
        #expect(didUri.value == "did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw")
    }

    @Test("Creates secp256k1 did:key matching TypeScript")
    func secp256k1DIDKey() async throws {
        let privateKey = hexToData(Self.privateKeyHex)
        let keypair = try await generateKeypair(algorithm: .secp256k1, privateKeyBytes: privateKey)
        let didUri = try createDIDKeyUri(keypair: keypair)
        #expect(didUri.value == "did:key:zQ3shWwxdiVHSYGtEgS5j5iF6Pe6biJHXqoec6dYGazNStWAC")
    }

    @Test("Different keys produce different DIDs")
    func uniqueDIDs() async throws {
        let kp1 = try await generateKeypair(algorithm: .ed25519)
        let kp2 = try await generateKeypair(algorithm: .ed25519)
        let did1 = try createDIDKeyUri(keypair: kp1)
        let did2 = try createDIDKeyUri(keypair: kp2)
        #expect(did1.value != did2.value)
    }

    @Test("isDIDKeyUri validates correctly")
    func isDIDKeyValidation() {
        #expect(isDIDKeyUri("did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw"))
        #expect(isDIDKeyUri("did:key:zQ3shWwxdiVHSYGtEgS5j5iF6Pe6biJHXqoec6dYGazNStWAC"))
        #expect(!isDIDKeyUri("did:web:example.com"))
        #expect(!isDIDKeyUri("did:key:abc")) // no 'z' prefix after did:key:
        #expect(!isDIDKeyUri("not-a-did"))
    }
}

// MARK: - did:key Resolution

@Suite("did:key Resolution")
struct DIDKeyResolutionTests {
    static let privateKeyHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"

    @Test("Resolves Ed25519 did:key to public key")
    func resolveEd25519() async throws {
        let privateKey = hexToData(Self.privateKeyHex)
        let keypair = try await generateKeypair(algorithm: .ed25519, privateKeyBytes: privateKey)

        let (publicKey, algorithm) = try resolveDIDKey("did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw")

        #expect(algorithm == .ed25519)
        #expect(publicKey == keypair.publicKey)
        #expect(publicKey.count == 32)
    }

    @Test("Resolves secp256k1 did:key to public key")
    func resolveSecp256k1() async throws {
        let privateKey = hexToData(Self.privateKeyHex)
        let keypair = try await generateKeypair(algorithm: .secp256k1, privateKeyBytes: privateKey)

        let (publicKey, algorithm) = try resolveDIDKey("did:key:zQ3shWwxdiVHSYGtEgS5j5iF6Pe6biJHXqoec6dYGazNStWAC")

        #expect(algorithm == .secp256k1)
        #expect(publicKey == keypair.publicKey)
        #expect(publicKey.count == 33)
    }

    @Test("Round-trips create → resolve for Ed25519")
    func roundTripEd25519() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let didUri = try createDIDKeyUri(keypair: keypair)
        let (resolvedKey, resolvedAlg) = try resolveDIDKey(didUri.value)

        #expect(resolvedKey == keypair.publicKey)
        #expect(resolvedAlg == .ed25519)
    }

    @Test("Round-trips create → resolve for secp256k1")
    func roundTripSecp256k1() async throws {
        let keypair = try await generateKeypair(algorithm: .secp256k1)
        let didUri = try createDIDKeyUri(keypair: keypair)
        let (resolvedKey, resolvedAlg) = try resolveDIDKey(didUri.value)

        #expect(resolvedKey == keypair.publicKey)
        #expect(resolvedAlg == .secp256k1)
    }

    @Test("Rejects invalid did:key URI")
    func rejectInvalid() {
        #expect(throws: DIDError.invalidDIDUri) {
            try resolveDIDKey("did:web:example.com")
        }
        #expect(throws: DIDError.invalidDIDUri) {
            try resolveDIDKey("not-a-did")
        }
    }
}

// MARK: - DID Document

@Suite("DID Document")
struct DIDDocumentTests {
    @Test("Creates DID Document for Ed25519 keypair")
    func ed25519Document() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let doc = try createDIDKeyDocument(keypair: keypair)

        #expect(doc.id.hasPrefix("did:key:z6Mk"))
        #expect(doc.verificationMethod?.count == 1)
        #expect(doc.verificationMethod?[0].type == "Multikey")
        #expect(doc.verificationMethod?[0].publicKeyMultibase != nil)
        #expect(doc.authentication?.count == 1)
        #expect(doc.assertionMethod?.count == 1)
    }

    @Test("Creates DID Document for secp256k1 keypair")
    func secp256k1Document() async throws {
        let keypair = try await generateKeypair(algorithm: .secp256k1)
        let doc = try createDIDKeyDocument(keypair: keypair)

        #expect(doc.id.hasPrefix("did:key:zQ3s"))
        #expect(doc.verificationMethod?.count == 1)
        #expect(doc.verificationMethod?[0].type == "Multikey")
        #expect(doc.verificationMethod?[0].controller == doc.id)
    }

    @Test("DID Document serializes to JSON")
    func jsonSerialization() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let doc = try createDIDKeyDocument(keypair: keypair)

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(doc)
        let json = String(data: data, encoding: .utf8)!

        #expect(json.contains("\"@context\""))
        #expect(json.contains("www.w3.org"))
        #expect(json.contains("w3id.org"))
        #expect(json.contains("\"Multikey\""))

        // Round-trip JSON
        let decoded = try JSONDecoder().decode(DIDDocument.self, from: data)
        #expect(decoded.id == doc.id)
    }

    @Test("Verification method ID matches DID fragment")
    func vmIdFormat() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let doc = try createDIDKeyDocument(keypair: keypair)
        let vm = doc.verificationMethod![0]

        #expect(vm.id.hasPrefix(doc.id))
        #expect(vm.id.contains("#"))
        #expect(doc.authentication?[0] == vm.id)
        #expect(doc.assertionMethod?[0] == vm.id)
    }
}
