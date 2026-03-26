import Foundation

/// Errors that can occur during payment operations
public enum PaymentError: Error, Sendable {
    case invalidRequest
    case invalidReceipt
    case invalidPaymentRequestToken
    case untrustedIssuer
}
