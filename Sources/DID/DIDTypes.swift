import Foundation

/// A DID URI string (e.g., "did:key:z6Mk...")
public struct DIDUri: Sendable, Equatable, Hashable, Codable {
    public let value: String

    public init(_ value: String) throws {
        guard Self.isValid(value) else {
            throw DIDError.invalidDIDUri
        }
        self.value = value
    }

    /// The DID method (e.g., "key", "web", "pkh")
    public var method: String {
        value.split(separator: ":").dropFirst().first.map(String.init) ?? ""
    }

    /// The method-specific identifier
    public var identifier: String {
        let parts = value.split(separator: ":", maxSplits: 2)
        return parts.count >= 3 ? String(parts[2]) : ""
    }

    public static func isValid(_ string: String) -> Bool {
        let parts = string.split(separator: ":")
        return parts.count >= 3 && parts[0] == "did"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let str = try container.decode(String.self)
        try self.init(str)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(value)
    }
}

/// W3C DID Document
public struct DIDDocument: Codable, Sendable {
    public var context: DIDContext
    public var id: String
    public var alsoKnownAs: [String]?
    public var controller: DIDController?
    public var verificationMethod: [VerificationMethod]?
    public var authentication: [String]?
    public var assertionMethod: [String]?
    public var capabilityDelegation: [String]?
    public var capabilityInvocation: [String]?
    public var service: [DIDService]?

    enum CodingKeys: String, CodingKey {
        case context = "@context"
        case id, alsoKnownAs, controller, verificationMethod
        case authentication, assertionMethod
        case capabilityDelegation, capabilityInvocation
        case service
    }

    public init(
        context: DIDContext = .single("https://www.w3.org/ns/did/v1"),
        id: String,
        alsoKnownAs: [String]? = nil,
        controller: DIDController? = nil,
        verificationMethod: [VerificationMethod]? = nil,
        authentication: [String]? = nil,
        assertionMethod: [String]? = nil,
        capabilityDelegation: [String]? = nil,
        capabilityInvocation: [String]? = nil,
        service: [DIDService]? = nil
    ) {
        self.context = context
        self.id = id
        self.alsoKnownAs = alsoKnownAs
        self.controller = controller
        self.verificationMethod = verificationMethod
        self.authentication = authentication
        self.assertionMethod = assertionMethod
        self.capabilityDelegation = capabilityDelegation
        self.capabilityInvocation = capabilityInvocation
        self.service = service
    }
}

/// JSON-LD @context — single string or array
public enum DIDContext: Codable, Sendable {
    case single(String)
    case multiple([String])

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let str = try? container.decode(String.self) {
            self = .single(str)
        } else {
            self = .multiple(try container.decode([String].self))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .single(let str):
            try container.encode(str)
        case .multiple(let arr):
            try container.encode(arr)
        }
    }
}

/// Controller — single DID or array of DIDs
public enum DIDController: Codable, Sendable {
    case single(String)
    case multiple([String])

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let str = try? container.decode(String.self) {
            self = .single(str)
        } else {
            self = .multiple(try container.decode([String].self))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .single(let str):
            try container.encode(str)
        case .multiple(let arr):
            try container.encode(arr)
        }
    }
}

/// Verification method within a DID Document
public struct VerificationMethod: Codable, Sendable {
    public var id: String
    public var type: String
    public var controller: String
    public var publicKeyJwk: PublicKeyJwk?
    public var publicKeyMultibase: String?
    public var blockchainAccountId: String?

    public init(
        id: String,
        type: String,
        controller: String,
        publicKeyJwk: PublicKeyJwk? = nil,
        publicKeyMultibase: String? = nil,
        blockchainAccountId: String? = nil
    ) {
        self.id = id
        self.type = type
        self.controller = controller
        self.publicKeyJwk = publicKeyJwk
        self.publicKeyMultibase = publicKeyMultibase
        self.blockchainAccountId = blockchainAccountId
    }
}

/// JWK representation for verification methods
public struct PublicKeyJwk: Codable, Sendable {
    public var kty: String
    public var crv: String
    public var x: String
    public var y: String?

    public init(kty: String, crv: String, x: String, y: String? = nil) {
        self.kty = kty
        self.crv = crv
        self.x = x
        self.y = y
    }
}

/// Service endpoint in a DID Document
public struct DIDService: Codable, Sendable {
    public var id: String
    public var type: String
    public var serviceEndpoint: String

    public init(id: String, type: String, serviceEndpoint: String) {
        self.id = id
        self.type = type
        self.serviceEndpoint = serviceEndpoint
    }
}
