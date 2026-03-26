import SwiftUI

@main
struct AgentWalletApp: App {
    @State private var wallet = WalletState()

    var body: some Scene {
        WindowGroup {
            TabView {
                IdentityTab()
                    .tabItem {
                        Label("Identity", systemImage: "person.badge.key")
                    }

                CredentialsTab()
                    .tabItem {
                        Label("Credentials", systemImage: "checkmark.seal")
                    }

                PaymentsTab()
                    .tabItem {
                        Label("Payments", systemImage: "creditcard")
                    }
            }
            .environment(wallet)
        }
    }
}
