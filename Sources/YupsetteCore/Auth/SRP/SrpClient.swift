import BigInt
import CommonCrypto
import Foundation
import Security

public enum SrpError: Error, Sendable, Equatable {
    case randomGenerationFailed(Int32)
    case invalidSalt
    case invalidServerPublicKey
    case unsupportedPasswordProtocol(String)
    case invalidIterationCount
    case keyDerivationFailed(Int32)
    case challengeNotProcessed
}

/// Fortiva-compatible SRP client using Apple GSA's 2048-bit group and
/// SHA-256/S2K password derivation. Password and proof material are never logged.
public struct SrpClient {
    private static let modulusHex = """
        AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050
        A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50
        E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8
        55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B
        CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748
        544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6
        AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6
        94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73
        """.replacingOccurrences(of: "\n", with: "")
    private static let byteWidth = 256
    private static let modulus = BigUInt(modulusHex, radix: 16)!
    private static let generator = BigUInt(2)
    private static let multiplier: BigUInt = {
        let input = concatenate(padded(modulus), padded(generator))
        return BigUInt(sha256(input))
    }()

    private let username: Data
    private let passwordDigest: Data
    private let privateA: BigUInt
    private let publicAValue: BigUInt
    public let publicA: Data

    private var proofM1: Data?
    private var derivedSessionKey: Data?

    public init(username: String, password: String) throws {
        var privateValue = BigUInt(0)
        var lastStatus: Int32 = errSecSuccess
        for _ in 0..<4 where privateValue.isZero {
            var randomBytes = [UInt8](repeating: 0, count: 32)
            lastStatus = randomBytes.withUnsafeMutableBufferPointer { buffer in
                SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
            }
            guard lastStatus == errSecSuccess else {
                throw SrpError.randomGenerationFailed(lastStatus)
            }
            privateValue = BigUInt(Data(randomBytes))
        }
        guard !privateValue.isZero else {
            throw SrpError.randomGenerationFailed(lastStatus)
        }

        let A = Self.generator.power(privateValue, modulus: Self.modulus)
        self.username = Data(username.utf8)
        self.passwordDigest = Self.sha256(Data(password.utf8))
        self.privateA = privateValue
        self.publicAValue = A
        self.publicA = Self.padded(A)
        self.proofM1 = nil
        self.derivedSessionKey = nil
    }

    /// Processes GSA's `s`, `B`, `i`, and `sp` fields and returns proof M1.
    public mutating func processChallenge(
        salt: Data,
        serverPublicKey: Data,
        iterations: UInt32,
        passwordProtocol: String
    ) throws -> Data {
        guard !salt.isEmpty, salt.count <= 1_024 else { throw SrpError.invalidSalt }
        guard !serverPublicKey.isEmpty else { throw SrpError.invalidServerPublicKey }
        guard serverPublicKey.count <= Self.byteWidth else { throw SrpError.invalidServerPublicKey }
        guard iterations > 0, iterations <= 10_000_000 else {
            throw SrpError.invalidIterationCount
        }
        guard passwordProtocol == "s2k" || passwordProtocol == "s2k_fo" else {
            throw SrpError.unsupportedPasswordProtocol(passwordProtocol)
        }

        let B = BigUInt(serverPublicKey)
        guard !B.isZero, B < Self.modulus else {
            throw SrpError.invalidServerPublicKey
        }

        let u = BigUInt(Self.sha256(Self.concatenate(Self.padded(publicAValue), Self.padded(B))))
        guard !u.isZero else { throw SrpError.invalidServerPublicKey }

        let pbkdfPassword = passwordProtocol == "s2k_fo"
            ? Data(Self.hex(passwordDigest).utf8)
            : passwordDigest
        let p = try Self.pbkdf2SHA256(
            password: pbkdfPassword,
            salt: salt,
            iterations: iterations
        )
        let inner = Self.sha256(Self.concatenate(Data([0x3a]), p))
        let x = BigUInt(Self.sha256(Self.concatenate(salt, inner)))

        let gToX = Self.generator.power(x, modulus: Self.modulus)
        let kgx = (Self.multiplier * gToX) % Self.modulus
        let base = (B + Self.modulus - kgx) % Self.modulus
        let exponent = privateA + (u * x)
        let sharedSecret = base.power(exponent, modulus: Self.modulus)
        let sessionKey = Self.sha256(Self.padded(sharedSecret))

        // Fortiva follows srp._pysrp here: hash N and g after padding, then
        // include the minimal unsigned encodings of A and B in M1.
        let hN = Self.sha256(Self.padded(Self.modulus))
        let hG = Self.sha256(Self.padded(Self.generator))
        let hXor = Data(zip(hN, hG).map { $0.0 ^ $0.1 })
        let hUsername = Self.sha256(username)
        let ABytes = publicAValue.serialize()
        let BBytes = B.serialize()
        let M1 = Self.sha256(Self.concatenate(hXor, hUsername, salt, ABytes, BBytes, sessionKey))

        self.proofM1 = M1
        self.derivedSessionKey = sessionKey
        return M1
    }

    public func verifyServerProof(_ serverProof: Data) throws -> Bool {
        guard let proofM1, let derivedSessionKey else {
            throw SrpError.challengeNotProcessed
        }
        let expected = Self.sha256(Self.concatenate(publicAValue.serialize(), proofM1, derivedSessionKey))
        return Self.constantTimeEqual(expected, serverProof)
    }

    public var sessionKey: Data? { derivedSessionKey }

    private static func padded(_ value: BigUInt) -> Data {
        let encoded = value.serialize()
        guard encoded.count < byteWidth else { return encoded }
        return concatenate(Data(repeating: 0, count: byteWidth - encoded.count), encoded)
    }

    private static func concatenate(_ values: Data...) -> Data {
        values.reduce(into: Data()) { result, value in
            result.append(value)
        }
    }

    private static func sha256(_ data: Data) -> Data {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        digest.withUnsafeMutableBufferPointer { output in
            data.withUnsafeBytes { input in
                _ = CC_SHA256(input.baseAddress, CC_LONG(data.count), output.baseAddress)
            }
        }
        return Data(digest)
    }

    private static func pbkdf2SHA256(
        password: Data,
        salt: Data,
        iterations: UInt32
    ) throws -> Data {
        var derived = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        let status = derived.withUnsafeMutableBufferPointer { output in
            password.withUnsafeBytes { passwordBuffer in
                salt.withUnsafeBytes { saltBuffer in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBuffer.bindMemory(to: Int8.self).baseAddress,
                        password.count,
                        saltBuffer.bindMemory(to: UInt8.self).baseAddress,
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        iterations,
                        output.baseAddress!,
                        output.count
                    )
                }
            }
        }
        guard status == kCCSuccess else { throw SrpError.keyDerivationFailed(status) }
        return Data(derived)
    }

    private static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    private static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var difference: UInt8 = 0
        for (left, right) in zip(lhs, rhs) {
            difference |= left ^ right
        }
        return difference == 0
    }
}
