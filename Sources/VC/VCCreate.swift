import Foundation

/// Parameters for creating an unsigned credential
public struct CreateCredentialParams {
    public var id: String?
    public var type: [String]
    public var issuer: String
    public var subject: String
    public var claims: [String: AnyClaim]
    public var issuanceDate: Date?
    public var expirationDate: Date?

    public init(
        id: String? = nil,
        type: [String] = [],
        issuer: String,
        subject: String,
        claims: [String: AnyClaim] = [:],
        issuanceDate: Date? = nil,
        expirationDate: Date? = nil
    ) {
        self.id = id
        self.type = type
        self.issuer = issuer
        self.subject = subject
        self.claims = claims
        self.issuanceDate = issuanceDate
        self.expirationDate = expirationDate
    }
}

/// Create an unsigned W3C Verifiable Credential
public func createCredential(_ params: CreateCredentialParams) -> W3CCredential {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]

    var types = ["VerifiableCredential"]
    for t in params.type where t != "VerifiableCredential" {
        types.append(t)
    }

    return W3CCredential(
        id: params.id,
        type: types,
        issuer: .object(CredentialIssuer.IssuerObject(id: params.issuer)),
        issuanceDate: formatter.string(from: params.issuanceDate ?? Date()),
        expirationDate: params.expirationDate.map { formatter.string(from: $0) },
        credentialSubject: CredentialSubject(id: params.subject, claims: params.claims)
    )
}

/// Create an unsigned W3C Verifiable Presentation
public func createPresentation(
    holder: String,
    credentials: [String] = [],
    type: [String] = [],
    id: String? = nil,
    issuanceDate: Date? = nil,
    expirationDate: Date? = nil
) -> W3CPresentation {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]

    var types = ["VerifiablePresentation"]
    for t in type where t != "VerifiablePresentation" {
        types.append(t)
    }

    return W3CPresentation(
        id: id,
        type: types,
        holder: holder,
        verifiableCredential: credentials.isEmpty ? nil : credentials,
        issuanceDate: issuanceDate.map { formatter.string(from: $0) },
        expirationDate: expirationDate.map { formatter.string(from: $0) }
    )
}
