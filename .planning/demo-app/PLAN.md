# AgentWallet Demo App — Plan

## Goal

Build an iOS demo app that showcases the full ACK-Swift SDK with two-phone interaction via QR codes. Two iPhone SEs can create identities, exchange credentials, and complete a payment flow — all using the native Swift SDK.

## Location

```
ack-swift/demos/AgentWallet/
```

Standalone Xcode project referencing `../../` as a local Swift package dependency.

## Architecture

**SwiftUI app, 3 tabs, iOS 15+, no server required.**

QR codes are the transport layer — one phone displays, the other scans. CoreImage generates QR codes, CodeScanner (SPM) handles scanning.

### Data Flow: Two-Phone Payment Demo

```
Phone A (Merchant)                    Phone B (Buyer)
─────────────────                    ────────────────
1. Create identity                   1. Create identity
2. Create PaymentRequest
3. Display QR (signed JWT)  ──scan── 4. Scan payment request QR
                                     5. Verify request JWT
                                     6. "Pay" (simulated)
                                     7. Create PaymentReceipt
8. Scan receipt QR  ─────────scan──  8. Display receipt QR (signed JWT)
9. Verify receipt ✓
```

## Waves

### Wave 1: Project Setup + Identity Tab

**Files:**
- `demos/AgentWallet/AgentWallet.xcodeproj` (Xcode project)
- `demos/AgentWallet/AgentWallet/AgentWalletApp.swift` — App entry point with TabView
- `demos/AgentWallet/AgentWallet/KeychainHelper.swift` — Persist keypair in Keychain
- `demos/AgentWallet/AgentWallet/WalletState.swift` — Observable shared state (keypair, DID, credentials)
- `demos/AgentWallet/AgentWallet/Views/IdentityTab.swift` — Create identity, show DID, DID Document JSON
- `demos/AgentWallet/AgentWallet/Info.plist` — Camera permission description

**Tasks:**
1. Create Xcode project at `demos/AgentWallet/` with local package dependency on `../../`
2. `WalletState` — @Observable class holding keypair, DID URI, and derived state. Loads from Keychain on launch.
3. `KeychainHelper` — Simple Keychain wrapper to persist/load Ed25519 private key bytes
4. `IdentityTab` — "Create Identity" button generates Ed25519 keypair, derives did:key, persists. Shows DID string (copyable) and expandable DID Document JSON.
5. `AgentWalletApp` — TabView with Identity/Credentials/Payments tabs

**Acceptance:** App launches, identity persists across restarts, DID and DID Document display correctly.

### Wave 2: QR Code Infrastructure

**Files:**
- `demos/AgentWallet/AgentWallet/Views/QRCodeView.swift` — Generate and display QR from string
- `demos/AgentWallet/AgentWallet/Views/ScannerView.swift` — Camera QR scanner (CodeScanner wrapper)

**Tasks:**
1. Add CodeScanner SPM dependency to Xcode project (`https://github.com/twostraws/CodeScanner`)
2. `QRCodeView` — Takes a string, generates QR via CoreImage CIQRCodeGenerator, scales and displays as Image. Handles large JWTs (QR error correction level L for max capacity).
3. `ScannerView` — Wraps CodeScannerView, returns scanned string via callback. Handles permission denied state.

**Acceptance:** Can display a JWT as QR code and scan it back on the other phone to get the same string.

### Wave 3: Credentials Tab

**Files:**
- `demos/AgentWallet/AgentWallet/Views/CredentialsTab.swift` — Issue/verify credentials
- `demos/AgentWallet/AgentWallet/Views/CredentialDetailView.swift` — Show decoded credential

**Tasks:**
1. `CredentialsTab` — Two sections:
   - **Issue**: "Issue Controller Credential" button creates a ControllerCredential (self-sovereign: you control yourself), signs it, adds to WalletState.credentials list. Shows as QR for other phone to scan.
   - **Verify**: "Scan Credential" opens scanner, decodes JWT, verifies signature against embedded issuer public key (resolved from did:key in `iss`), displays result with checkmark/X.
2. `CredentialDetailView` — Shows credential type, issuer, subject, claims, issuance date, expiration. Tap to see raw JWT.

**Acceptance:** Phone A issues a ControllerCredential, displays QR. Phone B scans it, verifies the signature, sees the decoded credential with a green checkmark.

### Wave 4: Payments Tab

**Files:**
- `demos/AgentWallet/AgentWallet/Views/PaymentsTab.swift` — Merchant/buyer flows
- `demos/AgentWallet/AgentWallet/Views/PaymentRequestView.swift` — Create and display payment request
- `demos/AgentWallet/AgentWallet/Views/PaymentReceiptView.swift` — Scan request, issue receipt

**Tasks:**
1. `PaymentsTab` — Segmented control: "Merchant" / "Buyer"
2. **Merchant mode** (`PaymentRequestView`):
   - Form: amount, currency (USD/EUR picker), description
   - "Create Request" → creates PaymentRequest, signs as JWT, displays QR
   - Below QR: "Scan Receipt" button → scans receipt QR from buyer, verifies it, shows success
3. **Buyer mode** (`PaymentReceiptView`):
   - "Scan Payment Request" → scans merchant's QR, decodes and verifies JWT, shows request details (amount, currency, recipient DID)
   - "Pay & Get Receipt" button → creates PaymentReceipt credential, signs it, displays as QR for merchant to scan
4. Wire up verification: merchant verifies receipt credential, shows payment complete with decoded details.

**Acceptance:** Full two-phone flow: Merchant creates request QR → Buyer scans, pays, shows receipt QR → Merchant scans receipt, verifies, shows success.

### Wave 5: Polish

**Tasks:**
1. App icon and launch screen
2. Empty states for each tab when no identity exists yet (prompt to create one)
3. Error handling — show alerts for verification failures, invalid QR codes, camera denied
4. Copy-to-clipboard for DID strings and JWTs
5. Light/dark mode support
6. Haptic feedback on successful scan/verify

## Dependencies

- **AgentCommerceKit** (local) — all SDK packages
- **CodeScanner** (SPM, `https://github.com/twostraws/CodeScanner`) — QR scanning
- **CoreImage** (system) — QR generation

## Key Decisions

- **Ed25519 only** for the demo — simpler UX, one algorithm path
- **Self-sovereign credentials** — you issue credentials about yourself (no external issuer needed for the demo)
- **No networking** — all exchange via QR codes, no server
- **Keychain for persistence** — private key survives app restarts
- **CodeScanner over raw AVFoundation** — saves ~300 lines of boilerplate for a demo app
- **QR error correction level L** — maximizes data capacity for JWT strings (JWTs can be 500+ chars)
