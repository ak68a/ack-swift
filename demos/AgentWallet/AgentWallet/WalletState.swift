import Foundation
import Observation
import Keys
import DID

@Observable @MainActor
final class WalletState {
    var keypair: Keypair?
    var didUri: DIDUri?
    var didDocument: DIDDocument?
    var credentials: [SignedCredential] = []
    var isLoading = false
    var error: String?

    var hasIdentity: Bool { keypair != nil }

    init() {
        loadFromKeychain()
    }

    func createIdentity() async {
        isLoading = true
        error = nil
        do {
            let kp = try await generateKeypair(algorithm: .ed25519)
            let did = try createDIDKeyUri(keypair: kp)
            let doc = try createDIDKeyDocument(keypair: kp)

            keypair = kp
            didUri = did
            didDocument = doc

            KeychainHelper.save(key: "agent-private-key", data: kp.privateKey)
        } catch {
            self.error = error.localizedDescription
        }
        isLoading = false
    }

    func resetIdentity() {
        keypair = nil
        didUri = nil
        didDocument = nil
        credentials = []
        KeychainHelper.delete(key: "agent-private-key")
    }

    private func loadFromKeychain() {
        guard let privateKeyData = KeychainHelper.load(key: "agent-private-key") else { return }

        Task {
            do {
                let kp = try await generateKeypair(algorithm: .ed25519, privateKeyBytes: privateKeyData)
                let did = try createDIDKeyUri(keypair: kp)
                let doc = try createDIDKeyDocument(keypair: kp)

                self.keypair = kp
                self.didUri = did
                self.didDocument = doc
            } catch {
                self.error = "Failed to restore identity: \(error.localizedDescription)"
            }
        }
    }
}

struct SignedCredential: Identifiable {
    let id = UUID()
    let jwt: String
    let label: String
    let date: Date
}
