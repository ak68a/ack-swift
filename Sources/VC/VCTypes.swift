import Foundation
import DID

/// W3C Verifiable Credential (unsigned)
public struct W3CCredential: Codable, Sendable {
    public var context: [String]
    public var id: String?
    public var type: [String]
    public var issuer: CredentialIssuer
    public var issuanceDate: String
    public var expirationDate: String?
    public var credentialSubject: CredentialSubject
    public var credentialStatus: CredentialStatus?

    enum CodingKeys: String, CodingKey {
        case context = "@context"
        case id, type, issuer, issuanceDate, expirationDate
        case credentialSubject, credentialStatus
    }

    public init(
        context: [String] = ["https://www.w3.org/2018/credentials/v1"],
        id: String? = nil,
        type: [String] = ["VerifiableCredential"],
        issuer: CredentialIssuer,
        issuanceDate: String,
        expirationDate: String? = nil,
        credentialSubject: CredentialSubject,
        credentialStatus: CredentialStatus? = nil
    ) {
        self.context = context
        self.id = id
        self.type = type
        self.issuer = issuer
        self.issuanceDate = issuanceDate
        self.expirationDate = expirationDate
        self.credentialSubject = credentialSubject
        self.credentialStatus = credentialStatus
    }
}

/// Credential issuer — can be a string DID or an object with id + extra fields
public enum CredentialIssuer: Codable, Sendable {
    case string(String)
    case object(IssuerObject)

    public var id: String {
        switch self {
        case .string(let s): return s
        case .object(let o): return o.id
        }
    }

    public struct IssuerObject: Codable, Sendable {
        public var id: String
        public init(id: String) { self.id = id }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let str = try? container.decode(String.self) {
            self = .string(str)
        } else {
            self = .object(try container.decode(IssuerObject.self))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let s): try container.encode(s)
        case .object(let o): try container.encode(o)
        }
    }
}

/// Credential subject with optional id and extensible claims
public struct CredentialSubject: Codable, Sendable {
    public var id: String?
    public var claims: [String: AnyClaim]

    public init(id: String? = nil, claims: [String: AnyClaim] = [:]) {
        self.id = id
        self.claims = claims
    }

    struct DynamicKey: CodingKey {
        var stringValue: String
        init(stringValue: String) { self.stringValue = stringValue }
        var intValue: Int? { nil }
        init?(intValue: Int) { nil }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: DynamicKey.self)
        var id: String? = nil
        var claims: [String: AnyClaim] = [:]

        for key in container.allKeys {
            if key.stringValue == "id" {
                id = try container.decodeIfPresent(String.self, forKey: key)
            } else {
                claims[key.stringValue] = try container.decode(AnyClaim.self, forKey: key)
            }
        }
        self.id = id
        self.claims = claims
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: DynamicKey.self)
        if let id {
            try container.encode(id, forKey: DynamicKey(stringValue: "id"))
        }
        for (key, value) in claims {
            try container.encode(value, forKey: DynamicKey(stringValue: key))
        }
    }
}

/// Type-erased claim value
public struct AnyClaim: Codable, Sendable {
    public let value: any Sendable

    public init(_ value: any Sendable) { self.value = value }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let str = try? container.decode(String.self) { value = str }
        else if let int = try? container.decode(Int.self) { value = int }
        else if let double = try? container.decode(Double.self) { value = double }
        else if let bool = try? container.decode(Bool.self) { value = bool }
        else if let arr = try? container.decode([AnyClaim].self) { value = arr }
        else if let dict = try? container.decode([String: AnyClaim].self) { value = dict }
        else { throw DecodingError.dataCorruptedError(in: container, debugDescription: "Unsupported claim type") }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch value {
        case let s as String: try container.encode(s)
        case let i as Int: try container.encode(i)
        case let d as Double: try container.encode(d)
        case let b as Bool: try container.encode(b)
        case let a as [AnyClaim]: try container.encode(a)
        case let d as [String: AnyClaim]: try container.encode(d)
        default: throw EncodingError.invalidValue(value, .init(codingPath: [], debugDescription: "Unsupported claim type"))
        }
    }
}

/// Credential status for revocation
public struct CredentialStatus: Codable, Sendable {
    public var id: String
    public var type: String

    public init(id: String, type: String) {
        self.id = id
        self.type = type
    }
}

/// W3C Verifiable Presentation (unsigned)
public struct W3CPresentation: Codable, Sendable {
    public var context: [String]
    public var id: String?
    public var type: [String]
    public var holder: String
    public var verifiableCredential: [String]?
    public var issuanceDate: String?
    public var expirationDate: String?

    enum CodingKeys: String, CodingKey {
        case context = "@context"
        case id, type, holder, verifiableCredential
        case issuanceDate, expirationDate
    }

    public init(
        context: [String] = ["https://www.w3.org/2018/credentials/v1"],
        id: String? = nil,
        type: [String] = ["VerifiablePresentation"],
        holder: String,
        verifiableCredential: [String]? = nil,
        issuanceDate: String? = nil,
        expirationDate: String? = nil
    ) {
        self.context = context
        self.id = id
        self.type = type
        self.holder = holder
        self.verifiableCredential = verifiableCredential
        self.issuanceDate = issuanceDate
        self.expirationDate = expirationDate
    }
}
