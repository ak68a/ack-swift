import Testing
import Foundation
@testable import Identity
@testable import VC
@testable import DID
@testable import Keys

@Suite("Controller Credential Creation")
struct ControllerCredentialCreationTests {
    @Test("Creates controller credential with required fields")
    func basicCreation() async throws {
        let controllerKp = try await generateKeypair(algorithm: .ed25519)
        let agentKp = try await generateKeypair(algorithm: .ed25519)
        let controllerDid = try createDIDKeyUri(keypair: controllerKp)
        let agentDid = try createDIDKeyUri(keypair: agentKp)

        let cred = createControllerCredential(CreateControllerCredentialParams(
            subject: agentDid.value,
            controller: controllerDid.value
        ))

        #expect(cred.type == ["VerifiableCredential", "ControllerCredential"])
        #expect(cred.credentialSubject.id == agentDid.value)
        #expect(cred.credentialSubject.claims["controller"]?.value as? String == controllerDid.value)
        #expect(cred.issuer.id == controllerDid.value) // defaults to controller
    }

    @Test("Defaults issuer to controller")
    func defaultIssuer() {
        let cred = createControllerCredential(CreateControllerCredentialParams(
            subject: "did:key:z6MkAgent",
            controller: "did:key:z6MkController"
        ))

        #expect(cred.issuer.id == "did:key:z6MkController")
    }

    @Test("Uses explicit issuer when provided")
    func explicitIssuer() {
        let cred = createControllerCredential(CreateControllerCredentialParams(
            subject: "did:key:z6MkAgent",
            controller: "did:key:z6MkController",
            issuer: "did:key:z6MkCustomIssuer"
        ))

        #expect(cred.issuer.id == "did:key:z6MkCustomIssuer")
    }

    @Test("Includes optional credential ID")
    func withId() {
        let cred = createControllerCredential(CreateControllerCredentialParams(
            id: "urn:uuid:test-id",
            subject: "did:key:z6MkAgent",
            controller: "did:key:z6MkController"
        ))

        #expect(cred.id == "urn:uuid:test-id")
    }
}

@Suite("Controller Credential Type Guards")
struct ControllerCredentialTypeGuardTests {
    @Test("isControllerClaim validates valid claims")
    func validClaim() {
        let subject = CredentialSubject(
            id: "did:key:z6MkAgent",
            claims: ["controller": AnyClaim("did:key:z6MkController")]
        )
        #expect(isControllerClaim(subject))
    }

    @Test("isControllerClaim rejects missing controller")
    func missingController() {
        let subject = CredentialSubject(id: "did:key:z6MkAgent")
        #expect(!isControllerClaim(subject))
    }

    @Test("isControllerClaim rejects missing id")
    func missingId() {
        let subject = CredentialSubject(
            claims: ["controller": AnyClaim("did:key:z6MkController")]
        )
        #expect(!isControllerClaim(subject))
    }

    @Test("isControllerCredential validates full credential")
    func validCredential() {
        let cred = createControllerCredential(CreateControllerCredentialParams(
            subject: "did:key:z6MkAgent",
            controller: "did:key:z6MkController"
        ))
        #expect(isControllerCredential(cred))
    }

    @Test("isControllerCredential rejects non-controller credential")
    func nonControllerCredential() {
        let cred = createCredential(CreateCredentialParams(
            type: ["OtherCredential"],
            issuer: "did:key:z6MkIssuer",
            subject: "did:key:z6MkSubject"
        ))
        #expect(!isControllerCredential(cred))
    }
}

@Suite("Controller Credential Signing")
struct ControllerCredentialSigningTests {
    @Test("Signs and verifies controller credential")
    func signAndVerify() async throws {
        let controllerKp = try await generateKeypair(algorithm: .ed25519)
        let agentKp = try await generateKeypair(algorithm: .ed25519)
        let controllerDid = try createDIDKeyUri(keypair: controllerKp)
        let agentDid = try createDIDKeyUri(keypair: agentKp)

        let cred = createControllerCredential(CreateControllerCredentialParams(
            subject: agentDid.value,
            controller: controllerDid.value
        ))

        let jwt = try signCredential(cred, keypair: controllerKp)
        let verified = try verifyCredential(
            jwt, publicKey: controllerKp.publicKey, algorithm: .ed25519
        )

        #expect(isControllerCredential(verified))
        #expect(verified.credentialSubject.claims["controller"]?.value as? String == controllerDid.value)
    }
}
