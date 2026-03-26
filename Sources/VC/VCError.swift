import Foundation

/// Errors that can occur during Verifiable Credential operations
public enum VCError: Error, Sendable {
    case invalidCredential
    case invalidProof
    case credentialExpired
    case untrustedIssuer
    case signingFailed
    case verificationFailed
}
