import Foundation

/// JWT header (JOSE header)
public struct JWSHeader: Codable, Sendable {
    public let alg: String
    public let typ: String

    public init(alg: JWTAlgorithm, typ: String = "JWT") {
        self.alg = alg.rawValue
        self.typ = typ
    }
}

/// Standard JWT claims
public struct JWTClaims: Codable, Sendable {
    public var iss: String?
    public var sub: String?
    public var aud: JWTAudience?
    public var exp: Int?
    public var nbf: Int?
    public var iat: Int?
    public var jti: String?

    /// Additional custom claims
    public var customClaims: [String: AnyCodable]?

    public init(
        iss: String? = nil,
        sub: String? = nil,
        aud: JWTAudience? = nil,
        exp: Int? = nil,
        nbf: Int? = nil,
        iat: Int? = nil,
        jti: String? = nil,
        customClaims: [String: AnyCodable]? = nil
    ) {
        self.iss = iss
        self.sub = sub
        self.aud = aud
        self.exp = exp
        self.nbf = nbf
        self.iat = iat
        self.jti = jti
        self.customClaims = customClaims
    }

    enum StaticCodingKeys: String, CodingKey {
        case iss, sub, aud, exp, nbf, iat, jti
    }

    struct DynamicKey: CodingKey {
        var stringValue: String
        init(stringValue: String) { self.stringValue = stringValue }
        var intValue: Int? { nil }
        init?(intValue: Int) { nil }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: StaticCodingKeys.self)
        iss = try container.decodeIfPresent(String.self, forKey: .iss)
        sub = try container.decodeIfPresent(String.self, forKey: .sub)
        aud = try container.decodeIfPresent(JWTAudience.self, forKey: .aud)
        exp = try container.decodeIfPresent(Int.self, forKey: .exp)
        nbf = try container.decodeIfPresent(Int.self, forKey: .nbf)
        iat = try container.decodeIfPresent(Int.self, forKey: .iat)
        jti = try container.decodeIfPresent(String.self, forKey: .jti)

        let dynamicContainer = try decoder.container(keyedBy: DynamicKey.self)
        let staticKeys = Set(StaticCodingKeys.allCases.map { $0.rawValue })
        var custom: [String: AnyCodable] = [:]
        for key in dynamicContainer.allKeys {
            guard !staticKeys.contains(key.stringValue) else { continue }
            let value = try dynamicContainer.decode(AnyCodable.self, forKey: key)
            custom[key.stringValue] = value
        }
        customClaims = custom.isEmpty ? nil : custom
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: StaticCodingKeys.self)
        try container.encodeIfPresent(iss, forKey: .iss)
        try container.encodeIfPresent(sub, forKey: .sub)
        try container.encodeIfPresent(aud, forKey: .aud)
        try container.encodeIfPresent(exp, forKey: .exp)
        try container.encodeIfPresent(nbf, forKey: .nbf)
        try container.encodeIfPresent(iat, forKey: .iat)
        try container.encodeIfPresent(jti, forKey: .jti)

        if let customClaims {
            var dynamicContainer = encoder.container(keyedBy: DynamicKey.self)
            for (key, value) in customClaims {
                try dynamicContainer.encode(value, forKey: DynamicKey(stringValue: key))
            }
        }
    }
}

extension JWTClaims.StaticCodingKeys: CaseIterable {}

/// Audience can be a single string or array of strings
public enum JWTAudience: Codable, Sendable, Equatable {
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

    /// Check if a given audience string is contained
    public func contains(_ audience: String) -> Bool {
        switch self {
        case .single(let str): return str == audience
        case .multiple(let arr): return arr.contains(audience)
        }
    }
}

/// Type-erased Codable wrapper for custom claims
public struct AnyCodable: Codable, Sendable {
    public let value: any Sendable

    public init(_ value: any Sendable) {
        self.value = value
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let str = try? container.decode(String.self) {
            value = str
        } else if let int = try? container.decode(Int.self) {
            value = int
        } else if let double = try? container.decode(Double.self) {
            value = double
        } else if let bool = try? container.decode(Bool.self) {
            value = bool
        } else if let arr = try? container.decode([AnyCodable].self) {
            value = arr
        } else if let dict = try? container.decode([String: AnyCodable].self) {
            value = dict
        } else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Unsupported type")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch value {
        case let str as String:
            try container.encode(str)
        case let int as Int:
            try container.encode(int)
        case let double as Double:
            try container.encode(double)
        case let bool as Bool:
            try container.encode(bool)
        case let arr as [AnyCodable]:
            try container.encode(arr)
        case let dict as [String: AnyCodable]:
            try container.encode(dict)
        default:
            throw EncodingError.invalidValue(value, .init(codingPath: [], debugDescription: "Unsupported type"))
        }
    }
}
