import SwiftUI
import Identity
import VC
import DID
import JWT
import Keys

struct CredentialsTab: View {
    @Environment(WalletState.self) private var wallet

    @State private var showScanner = false
    @State private var showQR = false
    @State private var selectedCredential: SignedCredential?
    @State private var verificationResult: VerificationResult?
    @State private var showVerificationResult = false

    var body: some View {
        NavigationStack {
            Group {
                if wallet.hasIdentity {
                    credentialsList
                } else {
                    noIdentityView
                }
            }
            .navigationTitle("Credentials")
            .sheet(isPresented: $showScanner) {
                ScannerView(title: "Scan Credential") { scanned in
                    verifyScannedCredential(scanned)
                }
            }
            .sheet(isPresented: $showQR) {
                if let cred = selectedCredential {
                    NavigationStack {
                        VStack(spacing: 16) {
                            Text(cred.label)
                                .font(.headline)
                            QRCodeView(string: cred.jwt, size: 280)
                            Text("Scan this QR code with another device to verify.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding()
                        .navigationTitle("Share Credential")
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbar {
                            ToolbarItem(placement: .confirmationAction) {
                                Button("Done") { showQR = false }
                            }
                        }
                    }
                }
            }
            .alert("Verification Result", isPresented: $showVerificationResult) {
                Button("OK") { verificationResult = nil }
            } message: {
                if let result = verificationResult {
                    Text(result.message)
                }
            }
        }
    }

    private var noIdentityView: some View {
        VStack(spacing: 16) {
            Spacer()
            Image(systemName: "checkmark.seal")
                .font(.system(size: 64))
                .foregroundStyle(.secondary)
            Text("Create an identity first")
                .font(.title3)
                .foregroundStyle(.secondary)
            Spacer()
        }
    }

    private var credentialsList: some View {
        List {
            Section {
                Button {
                    issueControllerCredential()
                } label: {
                    Label("Issue Controller Credential", systemImage: "plus.seal")
                }

                Button {
                    showScanner = true
                } label: {
                    Label("Scan & Verify Credential", systemImage: "qrcode.viewfinder")
                }
            }

            if !wallet.credentials.isEmpty {
                Section("Issued Credentials") {
                    ForEach(wallet.credentials) { cred in
                        Button {
                            selectedCredential = cred
                            showQR = true
                        } label: {
                            HStack {
                                VStack(alignment: .leading) {
                                    Text(cred.label)
                                        .font(.subheadline.bold())
                                        .foregroundStyle(.primary)
                                    Text(cred.date, style: .date)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Image(systemName: "qrcode")
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
    }

    private func issueControllerCredential() {
        guard let kp = wallet.keypair, let did = wallet.didUri else { return }

        let cred = createControllerCredential(CreateControllerCredentialParams(
            subject: did.value,
            controller: did.value
        ))

        do {
            let jwt = try signCredential(cred, keypair: kp)
            let signed = SignedCredential(
                jwt: jwt,
                label: "ControllerCredential",
                date: Date()
            )
            wallet.credentials.append(signed)
        } catch {
            wallet.error = error.localizedDescription
        }
    }

    private func verifyScannedCredential(_ jwt: String) {
        do {
            let (header, claims, _, _) = try JWT.decodeJWT(jwt)

            guard let issuerDid = claims.iss, isDIDKeyUri(issuerDid) else {
                verificationResult = VerificationResult(success: false, message: "Invalid issuer DID in credential.")
                showVerificationResult = true
                return
            }

            let (publicKey, algorithm) = try resolveDIDKey(issuerDid)
            let keypairAlg: Keys.KeypairAlgorithm = algorithm

            let credential = try verifyCredential(
                jwt, publicKey: publicKey, algorithm: keypairAlg
            )

            let typeName = credential.type.last ?? "VerifiableCredential"
            verificationResult = VerificationResult(
                success: true,
                message: "Valid \(typeName)\n\nIssuer: \(credential.issuer.id)\nSubject: \(credential.credentialSubject.id ?? "N/A")"
            )
        } catch {
            verificationResult = VerificationResult(
                success: false,
                message: "Verification failed: \(error)"
            )
        }
        showVerificationResult = true
    }
}

private struct VerificationResult {
    let success: Bool
    let message: String
}
