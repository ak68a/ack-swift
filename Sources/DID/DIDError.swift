import Foundation

/// Errors that can occur during DID operations
public enum DIDError: Error, Sendable {
    case invalidDIDUri
    case unsupportedDIDMethod
    case invalidKeyLength
    case unsupportedCurve
    case decodingFailed
    case documentNotFound
    case invalidController
}
