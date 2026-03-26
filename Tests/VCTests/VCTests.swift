import Testing
import Foundation
@testable import VC
@testable import JWT
@testable import DID
@testable import Keys

// MARK: - Credential Creation

@Suite("Credential Creation")
struct CredentialCreationTests {
    @Test("Creates credential with required fields")
    func basicCreation() {
        let cred = createCredential(CreateCredentialParams(
            issuer: "did:key:z6MkIssuer",
            subject: "did:key:z6MkSubject"
        ))

        #expect(cred.context == ["https://www.w3.org/2018/credentials/v1"])
        #expect(cred.type == ["VerifiableCredential"])
        #expect(cred.issuer.id == "did:key:z6MkIssuer")
        #expect(cred.credentialSubject.id == "did:key:z6MkSubject")
        #expect(!cred.issuanceDate.isEmpty)
        #expect(cred.expirationDate == nil)
    }

    @Test("Creates credential with custom type")
    func customType() {
        let cred = createCredential(CreateCredentialParams(
            type: ["ExampleCredential"],
            issuer: "did:key:z6MkIssuer",
            subject: "did:key:z6MkSubject"
        ))

        #expect(cred.type == ["VerifiableCredential", "ExampleCredential"])
    }

    @Test("Deduplicates VerifiableCredential type")
    func deduplicateType() {
        let cred = createCredential(CreateCredentialParams(
            type: ["VerifiableCredential", "Custom"],
            issuer: "did:key:z6MkIssuer",
            subject: "did:key:z6MkSubject"
        ))

        #expect(cred.type == ["VerifiableCredential", "Custom"])
    }

    @Test("Creates credential with claims")
    func withClaims() {
        let cred = createCredential(CreateCredentialParams(
            issuer: "did:key:z6MkIssuer",
            subject: "did:key:z6MkSubject",
            claims: [
                "name": AnyClaim("Alice"),
                "age": AnyClaim(30),
            ]
        ))

        #expect(cred.credentialSubject.claims["name"]?.value as? String == "Alice")
        #expect(cred.credentialSubject.claims["age"]?.value as? Int == 30)
    }

    @Test("Creates credential with expiration date")
    func withExpiration() {
        let future = Date(timeIntervalSinceNow: 3600)
        let cred = createCredential(CreateCredentialParams(
            issuer: "did:key:z6MkIssuer",
            subject: "did:key:z6MkSubject",
            expirationDate: future
        ))

        #expect(cred.expirationDate != nil)
    }

    @Test("Creates credential with custom ID")
    func withId() {
        let cred = createCredential(CreateCredentialParams(
            id: "urn:uuid:12345",
            issuer: "did:key:z6MkIssuer",
            subject: "did:key:z6MkSubject"
        ))

        #expect(cred.id == "urn:uuid:12345")
    }
}

// MARK: - Credential Signing

@Suite("Credential Signing")
struct CredentialSigningTests {
    @Test("Signs and verifies credential with Ed25519")
    func signVerifyEd25519() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let didUri = try createDIDKeyUri(keypair: keypair)

        let cred = createCredential(CreateCredentialParams(
            type: ["TestCredential"],
            issuer: didUri.value,
            subject: "did:key:z6MkSubject",
            claims: ["role": AnyClaim("admin")]
        ))

        let jwt = try signCredential(cred, keypair: keypair)

        // JWT should have 3 segments
        #expect(jwt.split(separator: ".").count == 3)

        // Verify the credential
        let verified = try verifyCredential(
            jwt, publicKey: keypair.publicKey, algorithm: .ed25519
        )

        #expect(verified.issuer.id == didUri.value)
        #expect(verified.credentialSubject.id == "did:key:z6MkSubject")
        #expect(verified.type.contains("TestCredential"))
    }

    @Test("Signs and verifies credential with secp256k1")
    func signVerifySecp256k1() async throws {
        let keypair = try await generateKeypair(algorithm: .secp256k1)
        let didUri = try createDIDKeyUri(keypair: keypair)

        let cred = createCredential(CreateCredentialParams(
            issuer: didUri.value,
            subject: "did:key:z6MkSubject"
        ))

        let jwt = try signCredential(cred, keypair: keypair)
        let verified = try verifyCredential(
            jwt, publicKey: keypair.publicKey, algorithm: .secp256k1
        )

        #expect(verified.issuer.id == didUri.value)
    }

    @Test("Preserves credential claims through sign/verify")
    func preservesClaims() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)

        let cred = createCredential(CreateCredentialParams(
            type: ["AgentCredential"],
            issuer: "did:key:z6MkIssuer",
            subject: "did:key:z6MkSubject",
            claims: [
                "capability": AnyClaim("payments"),
                "level": AnyClaim(3),
            ]
        ))

        let jwt = try signCredential(cred, keypair: keypair)
        let verified = try verifyCredential(
            jwt, publicKey: keypair.publicKey, algorithm: .ed25519
        )

        #expect(verified.credentialSubject.claims["capability"]?.value as? String == "payments")
        #expect(verified.credentialSubject.claims["level"]?.value as? Int == 3)
        #expect(verified.type == ["VerifiableCredential", "AgentCredential"])
    }

    @Test("Rejects credential with wrong key")
    func rejectsWrongKey() async throws {
        let keypair1 = try await generateKeypair(algorithm: .ed25519)
        let keypair2 = try await generateKeypair(algorithm: .ed25519)

        let cred = createCredential(CreateCredentialParams(
            issuer: "did:key:z6MkIssuer",
            subject: "did:key:z6MkSubject"
        ))

        let jwt = try signCredential(cred, keypair: keypair1)

        #expect(throws: (any Error).self) {
            try verifyCredential(jwt, publicKey: keypair2.publicKey, algorithm: .ed25519)
        }
    }
}

// MARK: - Expiration

@Suite("Credential Expiration")
struct CredentialExpirationTests {
    @Test("Non-expired credential is not expired")
    func notExpired() {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let future = Date(timeIntervalSinceNow: 3600)

        let cred = W3CCredential(
            issuer: .string("did:key:z6MkIssuer"),
            issuanceDate: formatter.string(from: Date()),
            expirationDate: formatter.string(from: future),
            credentialSubject: CredentialSubject(id: "did:key:z6MkSubject")
        )

        #expect(!isExpired(cred))
    }

    @Test("Expired credential is expired")
    func expired() {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let past = Date(timeIntervalSinceNow: -3600)

        let cred = W3CCredential(
            issuer: .string("did:key:z6MkIssuer"),
            issuanceDate: formatter.string(from: Date()),
            expirationDate: formatter.string(from: past),
            credentialSubject: CredentialSubject(id: "did:key:z6MkSubject")
        )

        #expect(isExpired(cred))
    }

    @Test("Credential without expiration is not expired")
    func noExpiration() {
        let cred = W3CCredential(
            issuer: .string("did:key:z6MkIssuer"),
            issuanceDate: "2024-01-01T00:00:00.000Z",
            credentialSubject: CredentialSubject(id: "did:key:z6MkSubject")
        )

        #expect(!isExpired(cred))
    }

    @Test("Signed expired credential is rejected on verify")
    func signedExpiredRejected() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]

        let cred = W3CCredential(
            issuer: .string("did:key:z6MkIssuer"),
            issuanceDate: formatter.string(from: Date(timeIntervalSinceNow: -7200)),
            expirationDate: formatter.string(from: Date(timeIntervalSinceNow: -3600)),
            credentialSubject: CredentialSubject(id: "did:key:z6MkSubject")
        )

        let jwt = try signCredential(cred, keypair: keypair)

        #expect(throws: VCError.credentialExpired) {
            try verifyCredential(jwt, publicKey: keypair.publicKey, algorithm: .ed25519)
        }
    }
}

// MARK: - Trusted Issuers

@Suite("Trusted Issuers")
struct TrustedIssuersTests {
    @Test("Accepts trusted issuer")
    func acceptsTrusted() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let did = try createDIDKeyUri(keypair: keypair)

        let cred = createCredential(CreateCredentialParams(
            issuer: did.value,
            subject: "did:key:z6MkSubject"
        ))

        let jwt = try signCredential(cred, keypair: keypair)
        let verified = try verifyCredential(
            jwt, publicKey: keypair.publicKey, algorithm: .ed25519,
            trustedIssuers: [did.value]
        )

        #expect(verified.issuer.id == did.value)
    }

    @Test("Rejects untrusted issuer")
    func rejectsUntrusted() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let did = try createDIDKeyUri(keypair: keypair)

        let cred = createCredential(CreateCredentialParams(
            issuer: did.value,
            subject: "did:key:z6MkSubject"
        ))

        let jwt = try signCredential(cred, keypair: keypair)

        #expect(throws: VCError.untrustedIssuer) {
            try verifyCredential(
                jwt, publicKey: keypair.publicKey, algorithm: .ed25519,
                trustedIssuers: ["did:key:z6MkSomeOtherIssuer"]
            )
        }
    }
}

// MARK: - Presentation

@Suite("Presentation")
struct PresentationTests {
    @Test("Creates presentation with holder")
    func basicPresentation() {
        let pres = createPresentation(holder: "did:key:z6MkHolder")

        #expect(pres.context == ["https://www.w3.org/2018/credentials/v1"])
        #expect(pres.type == ["VerifiablePresentation"])
        #expect(pres.holder == "did:key:z6MkHolder")
        #expect(pres.verifiableCredential == nil)
    }

    @Test("Creates presentation with credentials")
    func withCredentials() {
        let pres = createPresentation(
            holder: "did:key:z6MkHolder",
            credentials: ["eyJ...jwt1", "eyJ...jwt2"]
        )

        #expect(pres.verifiableCredential?.count == 2)
    }
}

// MARK: - JSON Serialization

@Suite("VC JSON Serialization")
struct VCJsonTests {
    @Test("Credential round-trips through JSON")
    func credentialJsonRoundTrip() throws {
        let cred = createCredential(CreateCredentialParams(
            type: ["TestCredential"],
            issuer: "did:key:z6MkIssuer",
            subject: "did:key:z6MkSubject",
            claims: ["name": AnyClaim("Alice")]
        ))

        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let data = try encoder.encode(cred)
        let decoded = try JSONDecoder().decode(W3CCredential.self, from: data)

        #expect(decoded.issuer.id == "did:key:z6MkIssuer")
        #expect(decoded.credentialSubject.id == "did:key:z6MkSubject")
        #expect(decoded.credentialSubject.claims["name"]?.value as? String == "Alice")
        #expect(decoded.type == ["VerifiableCredential", "TestCredential"])
    }

    @Test("Presentation round-trips through JSON")
    func presentationJsonRoundTrip() throws {
        let pres = createPresentation(
            holder: "did:key:z6MkHolder",
            credentials: ["jwt1", "jwt2"],
            type: ["CustomPresentation"]
        )

        let data = try JSONEncoder().encode(pres)
        let decoded = try JSONDecoder().decode(W3CPresentation.self, from: data)

        #expect(decoded.holder == "did:key:z6MkHolder")
        #expect(decoded.type == ["VerifiablePresentation", "CustomPresentation"])
        #expect(decoded.verifiableCredential?.count == 2)
    }
}
