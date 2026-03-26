import SwiftUI
import CodeScanner

struct ScannerView: View {
    let title: String
    let onScan: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            CodeScannerView(
                codeTypes: [.qr],
                simulatedData: "simulated-qr-data",
                completion: handleScan
            )
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }

    private func handleScan(result: Result<ScanResult, ScanError>) {
        switch result {
        case .success(let scan):
            onScan(scan.string)
            dismiss()
        case .failure:
            dismiss()
        }
    }
}
