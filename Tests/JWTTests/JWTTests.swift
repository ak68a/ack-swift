import Testing
import Foundation
@testable import JWT
@testable import Keys

@Suite("JWT Signing and Verification")
struct JWTSigningTests {

    // MARK: - Round-trip sign/verify

    @Test("Round-trip with Ed25519")
    func roundTripEd25519() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let claims = JWTClaims(
            iss: "did:key:test",
            sub: "did:key:subject",
            iat: Int(Date().timeIntervalSince1970)
        )

        let jwt = try signJWT(claims: claims, keypair: keypair)
        let verified = try verifyJWT(jwt, publicKey: keypair.publicKey, algorithm: .ed25519)

        #expect(verified.claims.iss == "did:key:test")
        #expect(verified.claims.sub == "did:key:subject")
        #expect(verified.header.alg == "EdDSA")
        #expect(verified.header.typ == "JWT")
    }

    @Test("Round-trip with secp256k1")
    func roundTripSecp256k1() async throws {
        let keypair = try await generateKeypair(algorithm: .secp256k1)
        let claims = JWTClaims(
            iss: "did:key:issuer",
            sub: "did:key:subject",
            iat: Int(Date().timeIntervalSince1970)
        )

        let jwt = try signJWT(claims: claims, keypair: keypair)
        let verified = try verifyJWT(jwt, publicKey: keypair.publicKey, algorithm: .secp256k1)

        #expect(verified.claims.iss == "did:key:issuer")
        #expect(verified.claims.sub == "did:key:subject")
        #expect(verified.header.alg == "ES256K")
    }

    @Test("JWT has three base64url segments")
    func jwtFormat() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let claims = JWTClaims(iss: "test")

        let jwt = try signJWT(claims: claims, keypair: keypair)
        let parts = jwt.split(separator: ".")
        #expect(parts.count == 3)

        // Each part should be valid base64url
        for part in parts {
            #expect(String(part).base64urlDecoded != nil)
        }
    }

    // MARK: - Expiration

    @Test("Rejects expired token")
    func rejectsExpiredToken() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let claims = JWTClaims(
            iss: "test",
            exp: Int(Date().timeIntervalSince1970) - 3600 // expired 1 hour ago
        )

        let jwt = try signJWT(claims: claims, keypair: keypair)

        #expect(throws: JWTError.tokenExpired) {
            try verifyJWT(jwt, publicKey: keypair.publicKey, algorithm: .ed25519)
        }
    }

    @Test("Accepts non-expired token")
    func acceptsNonExpiredToken() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let claims = JWTClaims(
            iss: "test",
            exp: Int(Date().timeIntervalSince1970) + 3600 // expires in 1 hour
        )

        let jwt = try signJWT(claims: claims, keypair: keypair)
        let verified = try verifyJWT(jwt, publicKey: keypair.publicKey, algorithm: .ed25519)
        #expect(verified.claims.iss == "test")
    }

    // MARK: - Not Before

    @Test("Rejects not-yet-valid token")
    func rejectsNotYetValid() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let claims = JWTClaims(
            iss: "test",
            nbf: Int(Date().timeIntervalSince1970) + 3600 // valid in 1 hour
        )

        let jwt = try signJWT(claims: claims, keypair: keypair)

        #expect(throws: JWTError.tokenNotYetValid) {
            try verifyJWT(jwt, publicKey: keypair.publicKey, algorithm: .ed25519)
        }
    }

    @Test("Accepts token within clock skew")
    func acceptsWithinClockSkew() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let now = Int(Date().timeIntervalSince1970)
        let claims = JWTClaims(
            iss: "test",
            nbf: now + 30 // 30 seconds in the future
        )

        let jwt = try signJWT(claims: claims, keypair: keypair)

        // Default clock skew is 60 seconds, so 30s in the future should pass
        let verified = try verifyJWT(jwt, publicKey: keypair.publicKey, algorithm: .ed25519)
        #expect(verified.claims.iss == "test")
    }

    // MARK: - Invalid signature

    @Test("Rejects tampered payload")
    func rejectsTamperedPayload() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let claims = JWTClaims(iss: "original")

        let jwt = try signJWT(claims: claims, keypair: keypair)

        // Tamper with the payload segment
        var parts = jwt.split(separator: ".").map(String.init)
        let tamperedClaims = JWTClaims(iss: "tampered")
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let tamperedData = try encoder.encode(tamperedClaims)
        parts[1] = tamperedData.base64urlEncoded

        let tampered = parts.joined(separator: ".")

        #expect(throws: JWTError.invalidSignature) {
            try verifyJWT(tampered, publicKey: keypair.publicKey, algorithm: .ed25519)
        }
    }

    @Test("Rejects wrong public key")
    func rejectsWrongPublicKey() async throws {
        let keypair1 = try await generateKeypair(algorithm: .ed25519)
        let keypair2 = try await generateKeypair(algorithm: .ed25519)
        let claims = JWTClaims(iss: "test")

        let jwt = try signJWT(claims: claims, keypair: keypair1)

        #expect(throws: JWTError.invalidSignature) {
            try verifyJWT(jwt, publicKey: keypair2.publicKey, algorithm: .ed25519)
        }
    }

    @Test("Rejects wrong algorithm")
    func rejectsWrongAlgorithm() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let claims = JWTClaims(iss: "test")

        let jwt = try signJWT(claims: claims, keypair: keypair)

        #expect(throws: JWTError.unsupportedAlgorithm) {
            // Token was signed with EdDSA but we claim it's ES256K
            try verifyJWT(jwt, publicKey: keypair.publicKey, algorithm: .secp256k1)
        }
    }

    // MARK: - Malformed input

    @Test("Rejects malformed JWT string")
    func rejectsMalformedJWT() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)

        #expect(throws: JWTError.invalidFormat) {
            try verifyJWT("not.a.valid.jwt.string", publicKey: keypair.publicKey, algorithm: .ed25519)
        }

        #expect(throws: JWTError.invalidFormat) {
            try verifyJWT("onlytwoparts.here", publicKey: keypair.publicKey, algorithm: .ed25519)
        }
    }

    // MARK: - Issuer and audience validation

    @Test("Validates issuer when specified")
    func validatesIssuer() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let claims = JWTClaims(iss: "did:key:actual")

        let jwt = try signJWT(claims: claims, keypair: keypair)

        // Should pass with matching issuer
        let verified = try verifyJWT(
            jwt, publicKey: keypair.publicKey, algorithm: .ed25519,
            options: JWTVerifyOptions(issuer: "did:key:actual")
        )
        #expect(verified.claims.iss == "did:key:actual")

        // Should fail with wrong issuer
        #expect(throws: JWTError.invalidPayload) {
            try verifyJWT(
                jwt, publicKey: keypair.publicKey, algorithm: .ed25519,
                options: JWTVerifyOptions(issuer: "did:key:wrong")
            )
        }
    }

    @Test("Validates audience when specified")
    func validatesAudience() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let claims = JWTClaims(aud: .single("https://example.com"))

        let jwt = try signJWT(claims: claims, keypair: keypair)

        // Should pass with matching audience
        let verified = try verifyJWT(
            jwt, publicKey: keypair.publicKey, algorithm: .ed25519,
            options: JWTVerifyOptions(audience: "https://example.com")
        )
        #expect(verified.claims.aud == .single("https://example.com"))

        // Should fail with wrong audience
        #expect(throws: JWTError.invalidPayload) {
            try verifyJWT(
                jwt, publicKey: keypair.publicKey, algorithm: .ed25519,
                options: JWTVerifyOptions(audience: "https://wrong.com")
            )
        }
    }

    // MARK: - Custom claims

    @Test("Preserves custom claims through round-trip")
    func customClaimsRoundTrip() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let claims = JWTClaims(
            iss: "test",
            customClaims: [
                "role": AnyCodable("admin"),
                "level": AnyCodable(42),
            ]
        )

        let jwt = try signJWT(claims: claims, keypair: keypair)
        let verified = try verifyJWT(jwt, publicKey: keypair.publicKey, algorithm: .ed25519)

        #expect(verified.claims.customClaims?["role"]?.value as? String == "admin")
        #expect(verified.claims.customClaims?["level"]?.value as? Int == 42)
    }

    // MARK: - Audience encoding

    @Test("Handles multiple audiences")
    func multipleAudiences() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let claims = JWTClaims(
            iss: "test",
            aud: .multiple(["https://a.com", "https://b.com"])
        )

        let jwt = try signJWT(claims: claims, keypair: keypair)
        let verified = try verifyJWT(
            jwt, publicKey: keypair.publicKey, algorithm: .ed25519,
            options: JWTVerifyOptions(audience: "https://b.com")
        )
        #expect(verified.claims.aud == .multiple(["https://a.com", "https://b.com"]))
    }

    // MARK: - Algorithm mapping

    @Test("Algorithm mapping round-trips")
    func algorithmMapping() {
        #expect(keypairAlgorithmToJWT(.secp256k1) == .es256k)
        #expect(keypairAlgorithmToJWT(.ed25519) == .edDSA)
        #expect(jwtAlgorithmToKeypair(.es256k) == .secp256k1)
        #expect(jwtAlgorithmToKeypair(.edDSA) == .ed25519)
    }

    // MARK: - currentTime override

    @Test("currentTime option overrides system clock")
    func currentTimeOverride() async throws {
        let keypair = try await generateKeypair(algorithm: .ed25519)
        let claims = JWTClaims(
            iss: "test",
            exp: 1000
        )

        let jwt = try signJWT(claims: claims, keypair: keypair)

        // Should pass when currentTime is before expiry
        let verified = try verifyJWT(
            jwt, publicKey: keypair.publicKey, algorithm: .ed25519,
            options: JWTVerifyOptions(currentTime: 500)
        )
        #expect(verified.claims.exp == 1000)

        // Should fail when currentTime is after expiry
        #expect(throws: JWTError.tokenExpired) {
            try verifyJWT(
                jwt, publicKey: keypair.publicKey, algorithm: .ed25519,
                options: JWTVerifyOptions(currentTime: 2000)
            )
        }
    }
}
