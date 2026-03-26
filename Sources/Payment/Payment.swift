// Payment (ACK-Pay) package — Payment requests and receipts for agent commerce.
//
// Public API:
//   - createSignedPaymentRequest(_:issuerDid:keypair:) -> (PaymentRequest, String)
//   - createPaymentReceipt(...) -> W3CCredential
//   - signPaymentReceipt(_:keypair:) -> String
//   - verifyPaymentReceipt(_:publicKey:algorithm:trustedIssuers:) -> W3CCredential
//   - isPaymentRequest(_:) -> Bool
//   - isPaymentReceiptCredential(_:) -> Bool
//
// Types:
//   - PaymentRequest, PaymentOption, PaymentError
