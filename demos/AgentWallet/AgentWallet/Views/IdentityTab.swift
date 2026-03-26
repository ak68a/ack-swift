import SwiftUI
import DID

struct IdentityTab: View {
    @Environment(WalletState.self) private var wallet

    @State private var showDocument = false
    @State private var copied = false

    var body: some View {
        NavigationStack {
            Group {
                if wallet.hasIdentity {
                    identityView
                } else {
                    createIdentityView
                }
            }
            .navigationTitle("Identity")
        }
    }

    private var createIdentityView: some View {
        VStack(spacing: 24) {
            Spacer()

            Image(systemName: "person.badge.key")
                .font(.system(size: 64))
                .foregroundStyle(.secondary)

            Text("No Identity Yet")
                .font(.title2.bold())

            Text("Create a cryptographic identity to get started. This generates an Ed25519 keypair and a W3C Decentralized Identifier (DID).")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal)

            Button {
                Task { await wallet.createIdentity() }
            } label: {
                if wallet.isLoading {
                    ProgressView()
                        .frame(maxWidth: .infinity)
                } else {
                    Text("Create Identity")
                        .frame(maxWidth: .infinity)
                }
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(wallet.isLoading)
            .padding(.horizontal, 40)

            Spacer()
        }
    }

    private var identityView: some View {
        List {
            Section("DID") {
                if let did = wallet.didUri {
                    HStack {
                        Text(did.value)
                            .font(.system(.caption, design: .monospaced))
                            .lineLimit(2)
                        Spacer()
                        Button {
                            UIPasteboard.general.string = did.value
                            copied = true
                            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                                copied = false
                            }
                        } label: {
                            Image(systemName: copied ? "checkmark" : "doc.on.doc")
                                .foregroundStyle(copied ? .green : .accentColor)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            Section("Algorithm") {
                Label("Ed25519", systemImage: "key")
            }

            Section("Public Key") {
                if let kp = wallet.keypair {
                    Text(kp.publicKey.map { String(format: "%02x", $0) }.joined())
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
            }

            Section {
                DisclosureGroup("DID Document", isExpanded: $showDocument) {
                    if let doc = wallet.didDocument {
                        let encoder = JSONEncoder()
                        let _ = { encoder.outputFormatting = [.prettyPrinted, .sortedKeys] }()
                        if let data = try? encoder.encode(doc),
                           let json = String(data: data, encoding: .utf8) {
                            Text(json)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                    }
                }
            }

            Section {
                Button("Reset Identity", role: .destructive) {
                    wallet.resetIdentity()
                }
            }
        }
    }
}
