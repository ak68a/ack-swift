import Foundation

/// Errors that can occur during JWT operations
public enum JWTError: Error, Sendable {
    case invalidFormat
    case invalidHeader
    case invalidPayload
    case invalidSignature
    case tokenExpired
    case tokenNotYetValid
    case unsupportedAlgorithm
    case signingFailed
}
