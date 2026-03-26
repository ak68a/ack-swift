import Foundation
import VC
import DID

/// Parameters for creating a controller credential
public struct CreateControllerCredentialParams {
    /// Optional credential ID
    public var id: String?
    /// Subject DID (the agent being controlled)
    public var subject: String
    /// Controller DID (the entity controlling the agent)
    public var controller: String
    /// Issuer DID (defaults to controller if not provided)
    public var issuer: String?

    public init(
        id: String? = nil,
        subject: String,
        controller: String,
        issuer: String? = nil
    ) {
        self.id = id
        self.subject = subject
        self.controller = controller
        self.issuer = issuer
    }
}

/// Create an unsigned ControllerCredential.
///
/// A ControllerCredential attests that `subject` is controlled by `controller`.
/// The credential type is ["VerifiableCredential", "ControllerCredential"].
public func createControllerCredential(_ params: CreateControllerCredentialParams) -> W3CCredential {
    let issuerDid = params.issuer ?? params.controller

    return createCredential(CreateCredentialParams(
        id: params.id,
        type: ["ControllerCredential"],
        issuer: issuerDid,
        subject: params.subject,
        claims: [
            "controller": AnyClaim(params.controller),
        ]
    ))
}

/// Check if a credential subject contains a valid controller claim
/// (has both `id` and `controller` string fields)
public func isControllerClaim(_ subject: CredentialSubject) -> Bool {
    guard subject.id != nil else { return false }
    guard let controller = subject.claims["controller"]?.value as? String,
          !controller.isEmpty else { return false }
    return true
}

/// Check if a W3CCredential is a ControllerCredential
public func isControllerCredential(_ credential: W3CCredential) -> Bool {
    credential.type.contains("ControllerCredential") && isControllerClaim(credential.credentialSubject)
}
