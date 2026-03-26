import Testing
import Foundation
@testable import Payment
@testable import VC
@testable import DID
@testable import JWT
@testable import Keys

// MARK: - Payment Request Types

@Suite("Payment Request")
struct PaymentRequestTests {
    static let sampleRequest = PaymentRequest(
        id: "req-001",
        description: "Test payment",
        paymentOptions: [
            PaymentOption(
                id: "opt-1",
                amount: "1000",
                decimals: 2,
                currency: "USD",
                recipient: "did:key:z6MkRecipient"
            )
        ]
    )

    @Test("isPaymentRequest validates correctly")
    func validation() {
        #expect(isPaymentRequest(Self.sampleRequest))
    }

    @Test("isPaymentRequest rejects empty options")
    func rejectsEmptyOptions() {
        let req = PaymentRequest(id: "req-002", paymentOptions: [])
        #expect(!isPaymentRequest(req))
    }

    @Test("isPaymentRequest rejects empty id")
    func rejectsEmptyId() {
        let req = PaymentRequest(
            id: "",
            paymentOptions: [
                PaymentOption(id: "opt-1", amount: "100", decimals: 0, currency: "USD", recipient: "addr")
            ]
        )
        #expect(!isPaymentRequest(req))
    }

    @Test("PaymentRequest round-trips through JSON")
    func jsonRoundTrip() throws {
        let data = try JSONEncoder().encode(Self.sampleRequest)
        let decoded = try JSONDecoder().decode(PaymentRequest.self, from: data)

        #expect(decoded.id == "req-001")
        #expect(decoded.description == "Test payment")
        #expect(decoded.paymentOptions.count == 1)
        #expect(decoded.paymentOptions[0].amount == "1000")
        #expect(decoded.paymentOptions[0].currency == "USD")
    }
}

// MARK: - Signed Payment Request

@Suite("Signed Payment Request")
struct SignedPaymentRequestTests {
    @Test("Creates signed payment request JWT")
    func createSigned() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let did = try createDIDKeyUri(keypair: keypair)

        let request = PaymentRequest(
            id: "req-001",
            paymentOptions: [
                PaymentOption(
                    id: "opt-1",
                    amount: "500",
                    decimals: 2,
                    currency: "USD",
                    recipient: did.value
                )
            ]
        )

        let (returnedRequest, token) = try createSignedPaymentRequest(
            request, issuerDid: did.value, keypair: keypair
        )

        #expect(returnedRequest.id == "req-001")
        #expect(token.split(separator: ".").count == 3)

        // Verify the JWT
        let verified = try verifyJWT(
            token, publicKey: keypair.publicKey, algorithm: .ed25519
        )
        #expect(verified.claims.iss == did.value)
        #expect(verified.claims.sub == "req-001")
    }
}

// MARK: - Payment Receipt

@Suite("Payment Receipt")
struct PaymentReceiptTests {
    @Test("Creates payment receipt credential")
    func basicCreation() {
        let receipt = createPaymentReceipt(
            paymentRequestToken: "eyJ...test-token",
            paymentOptionId: "opt-1",
            issuerDid: "did:key:z6MkIssuer",
            payerDid: "did:key:z6MkPayer"
        )

        #expect(receipt.type.contains("PaymentReceiptCredential"))
        #expect(receipt.issuer.id == "did:key:z6MkIssuer")
        #expect(receipt.credentialSubject.id == "did:key:z6MkPayer")
        #expect(receipt.credentialSubject.claims["paymentRequestToken"]?.value as? String == "eyJ...test-token")
        #expect(receipt.credentialSubject.claims["paymentOptionId"]?.value as? String == "opt-1")
    }

    @Test("isPaymentReceiptCredential validates correctly")
    func typeGuard() {
        let receipt = createPaymentReceipt(
            paymentRequestToken: "eyJ...token",
            paymentOptionId: "opt-1",
            issuerDid: "did:key:z6MkIssuer",
            payerDid: "did:key:z6MkPayer"
        )
        #expect(isPaymentReceiptCredential(receipt))
    }

    @Test("isPaymentReceiptCredential rejects non-receipt")
    func rejectsNonReceipt() {
        let cred = createCredential(CreateCredentialParams(
            issuer: "did:key:z6MkIssuer",
            subject: "did:key:z6MkSubject"
        ))
        #expect(!isPaymentReceiptCredential(cred))
    }

    @Test("Signs and verifies payment receipt")
    func signAndVerify() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let did = try createDIDKeyUri(keypair: keypair)

        let receipt = createPaymentReceipt(
            paymentRequestToken: "eyJ...test-token",
            paymentOptionId: "opt-1",
            issuerDid: did.value,
            payerDid: "did:key:z6MkPayer"
        )

        let jwt = try signPaymentReceipt(receipt, keypair: keypair)
        let verified = try verifyPaymentReceipt(
            jwt, publicKey: keypair.publicKey, algorithm: .ed25519
        )

        #expect(isPaymentReceiptCredential(verified))
        #expect(verified.credentialSubject.claims["paymentOptionId"]?.value as? String == "opt-1")
    }

    @Test("Rejects receipt with wrong key")
    func rejectsWrongKey() async throws {
        let kp1 = try await generateKeypair(algorithm: .ed25519)
        let kp2 = try await generateKeypair(algorithm: .ed25519)

        let receipt = createPaymentReceipt(
            paymentRequestToken: "eyJ...token",
            paymentOptionId: "opt-1",
            issuerDid: "did:key:z6MkIssuer",
            payerDid: "did:key:z6MkPayer"
        )

        let jwt = try signPaymentReceipt(receipt, keypair: kp1)

        #expect(throws: (any Error).self) {
            try verifyPaymentReceipt(jwt, publicKey: kp2.publicKey, algorithm: .ed25519)
        }
    }

    @Test("Verifies with trusted issuers")
    func trustedIssuers() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let did = try createDIDKeyUri(keypair: keypair)

        let receipt = createPaymentReceipt(
            paymentRequestToken: "eyJ...token",
            paymentOptionId: "opt-1",
            issuerDid: did.value,
            payerDid: "did:key:z6MkPayer"
        )

        let jwt = try signPaymentReceipt(receipt, keypair: keypair)

        // Should pass with trusted issuer
        let verified = try verifyPaymentReceipt(
            jwt, publicKey: keypair.publicKey, algorithm: .ed25519,
            trustedIssuers: [did.value]
        )
        #expect(verified.issuer.id == did.value)

        // Should fail with untrusted
        #expect(throws: (any Error).self) {
            try verifyPaymentReceipt(
                jwt, publicKey: keypair.publicKey, algorithm: .ed25519,
                trustedIssuers: ["did:key:z6MkOther"]
            )
        }
    }
}
