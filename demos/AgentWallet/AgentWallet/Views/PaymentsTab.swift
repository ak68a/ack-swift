import SwiftUI
import Payment
import VC
import DID
import JWT
import Keys

struct PaymentsTab: View {
    @Environment(WalletState.self) private var wallet

    @State private var mode: PaymentMode = .merchant

    enum PaymentMode: String, CaseIterable {
        case merchant = "Merchant"
        case buyer = "Buyer"
    }

    var body: some View {
        NavigationStack {
            Group {
                if wallet.hasIdentity {
                    VStack(spacing: 0) {
                        Picker("Mode", selection: $mode) {
                            ForEach(PaymentMode.allCases, id: \.self) { m in
                                Text(m.rawValue).tag(m)
                            }
                        }
                        .pickerStyle(.segmented)
                        .padding()

                        switch mode {
                        case .merchant:
                            MerchantView()
                        case .buyer:
                            BuyerView()
                        }
                    }
                } else {
                    VStack(spacing: 16) {
                        Spacer()
                        Image(systemName: "creditcard")
                            .font(.system(size: 64))
                            .foregroundStyle(.secondary)
                        Text("Create an identity first")
                            .font(.title3)
                            .foregroundStyle(.secondary)
                        Spacer()
                    }
                }
            }
            .navigationTitle("Payments")
        }
    }
}

// MARK: - Merchant View

private struct MerchantView: View {
    @Environment(WalletState.self) private var wallet

    @State private var amount = "10.00"
    @State private var currency = "USD"
    @State private var description = ""
    @State private var requestToken: String?
    @State private var showReceiptScanner = false
    @State private var receiptResult: String?
    @State private var showReceiptResult = false

    let currencies = ["USD", "EUR", "GBP"]

    var body: some View {
        List {
            Section("Payment Request") {
                TextField("Amount", text: $amount)
                    .keyboardType(.decimalPad)
                Picker("Currency", selection: $currency) {
                    ForEach(currencies, id: \.self) { Text($0) }
                }
                TextField("Description (optional)", text: $description)

                Button("Create Payment Request") {
                    createRequest()
                }
                .disabled(amount.isEmpty)
            }

            if let token = requestToken {
                Section("Payment Request QR") {
                    VStack(spacing: 12) {
                        QRCodeView(string: token, size: 240)
                        Text("Show this to the buyer")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                }

                Section {
                    Button {
                        showReceiptScanner = true
                    } label: {
                        Label("Scan Payment Receipt", systemImage: "qrcode.viewfinder")
                    }
                }
            }
        }
        .sheet(isPresented: $showReceiptScanner) {
            ScannerView(title: "Scan Receipt") { scanned in
                verifyReceipt(scanned)
            }
        }
        .alert("Receipt Verification", isPresented: $showReceiptResult) {
            Button("OK") { receiptResult = nil }
        } message: {
            Text(receiptResult ?? "")
        }
    }

    private func createRequest() {
        guard let kp = wallet.keypair, let did = wallet.didUri else { return }

        let request = PaymentRequest(
            id: UUID().uuidString,
            description: description.isEmpty ? nil : description,
            paymentOptions: [
                PaymentOption(
                    id: "opt-1",
                    amount: amount,
                    decimals: 2,
                    currency: currency,
                    recipient: did.value
                )
            ]
        )

        do {
            let (_, token) = try createSignedPaymentRequest(
                request, issuerDid: did.value, keypair: kp
            )
            requestToken = token
        } catch {
            wallet.error = error.localizedDescription
        }
    }

    private func verifyReceipt(_ jwt: String) {
        do {
            let (_, claims, _, _) = try decodeJWT(jwt)
            guard let issuerDid = claims.iss, isDIDKeyUri(issuerDid) else {
                receiptResult = "Invalid issuer DID in receipt."
                showReceiptResult = true
                return
            }

            let (publicKey, algorithm) = try resolveDIDKey(issuerDid)
            let credential = try verifyPaymentReceipt(
                jwt, publicKey: publicKey, algorithm: algorithm
            )

            let optionId = credential.credentialSubject.claims["paymentOptionId"]?.value as? String ?? "unknown"
            receiptResult = "Payment verified!\n\nPayer: \(credential.credentialSubject.id ?? "N/A")\nOption: \(optionId)"
        } catch {
            receiptResult = "Verification failed: \(error)"
        }
        showReceiptResult = true
    }
}

// MARK: - Buyer View

private struct BuyerView: View {
    @Environment(WalletState.self) private var wallet

    @State private var showRequestScanner = false
    @State private var scannedRequest: ScannedRequest?
    @State private var receiptJwt: String?

    var body: some View {
        List {
            Section {
                Button {
                    showRequestScanner = true
                } label: {
                    Label("Scan Payment Request", systemImage: "qrcode.viewfinder")
                }
            }

            if let request = scannedRequest {
                Section("Payment Request") {
                    LabeledContent("Amount", value: "\(request.amount) \(request.currency)")
                    if let desc = request.description {
                        LabeledContent("Description", value: desc)
                    }
                    LabeledContent("Recipient") {
                        Text(request.recipientDid)
                            .font(.caption2)
                            .lineLimit(1)
                    }
                }

                if receiptJwt == nil {
                    Section {
                        Button("Pay & Issue Receipt") {
                            issueReceipt(for: request)
                        }
                        .buttonStyle(.borderedProminent)
                        .frame(maxWidth: .infinity)
                        .listRowInsets(EdgeInsets())
                        .listRowBackground(Color.clear)
                    }
                }
            }

            if let jwt = receiptJwt {
                Section("Payment Receipt QR") {
                    VStack(spacing: 12) {
                        QRCodeView(string: jwt, size: 240)
                        Text("Show this to the merchant")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                }
            }
        }
        .sheet(isPresented: $showRequestScanner) {
            ScannerView(title: "Scan Payment Request") { scanned in
                parseRequest(scanned)
            }
        }
    }

    private func parseRequest(_ jwt: String) {
        do {
            let (_, claims, _, _) = try decodeJWT(jwt)

            let amount = (claims.customClaims?["paymentOptions"]?.value as? [JWT.AnyCodable])?.first
            let amountStr = (amount?.value as? [String: JWT.AnyCodable])?["amount"]?.value as? String ?? "?"
            let currency = (amount?.value as? [String: JWT.AnyCodable])?["currency"]?.value as? String ?? "?"
            let recipient = (amount?.value as? [String: JWT.AnyCodable])?["recipient"]?.value as? String ?? "?"
            let desc = claims.customClaims?["description"]?.value as? String

            scannedRequest = ScannedRequest(
                token: jwt,
                amount: amountStr,
                currency: currency,
                description: desc,
                recipientDid: recipient,
                optionId: (amount?.value as? [String: JWT.AnyCodable])?["id"]?.value as? String ?? "opt-1"
            )
            receiptJwt = nil
        } catch {
            wallet.error = "Failed to parse payment request: \(error)"
        }
    }

    private func issueReceipt(for request: ScannedRequest) {
        guard let kp = wallet.keypair, let did = wallet.didUri else { return }

        let receipt = createPaymentReceipt(
            paymentRequestToken: request.token,
            paymentOptionId: request.optionId,
            issuerDid: did.value,
            payerDid: did.value
        )

        do {
            receiptJwt = try signPaymentReceipt(receipt, keypair: kp)
        } catch {
            wallet.error = error.localizedDescription
        }
    }
}

private struct ScannedRequest {
    let token: String
    let amount: String
    let currency: String
    let description: String?
    let recipientDid: String
    let optionId: String
}
