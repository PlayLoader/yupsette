import CryptoKit
import Foundation
import os

public enum SrpAuthenticationError: Error, Sendable, Equatable {
    case missingField(String)
    case invalidField(String)
    case invalidIterationCount
    case serverProofMissing
    case serverProofRejected
    case serverRejected(Int64, String?)
    case missingAppTokenMaterial
    case appTokenRejected(Int64)
    case invalidEncryptedAppToken
    case appTokenDecryptionFailed
    case appTokenMissing
}

/// Result of GSA init/complete. The session key stays secret for `spd` handling.
public struct SrpAuthenticationResult: Sendable {
    public let response: [String: PropertyListValue]
    public let sessionKey: Data

    public init(response: [String: PropertyListValue], sessionKey: Data) {
        self.response = response
        self.sessionKey = sessionKey
    }
}

public struct SrpAuthenticationFlow: Sendable {
    private static let logger = Logger(subsystem: "com.playloader.yupsette", category: "SRP")
    private let logHandler: AuthLogHandler?

    public init(logHandler: AuthLogHandler? = nil) {
        self.logHandler = logHandler
    }

    public func authenticate(
        using gsa: any GSARequesting,
        appleID: String,
        password: String
    ) async throws -> SrpAuthenticationResult {
        Self.logger.notice("SRP sign-in started")
        logHandler?.record("SRP: authentication started")
        var srp = try SrpClient(username: appleID, password: password)
        let initResponse = try await gsa.request(
            operation: "init",
            parameters: [
                "A2k": .data(srp.publicA),
                "ps": .array([.string("s2k"), .string("s2k_fo")]),
                "u": .string(appleID)
            ]
        )
        Self.logStatus("init", response: initResponse)
        try Self.rejectIfNeeded(initResponse)

        let passwordProtocol = try requiredString(initResponse["sp"], field: "sp")
        let salt = try requiredData(initResponse["s"], field: "s")
        let serverPublicKey = try requiredData(initResponse["B"], field: "B")
        let iterations = try requiredInteger(initResponse["i"], field: "i")
        guard iterations > 0, let iterationCount = UInt32(exactly: iterations) else {
            throw SrpAuthenticationError.invalidIterationCount
        }
        let challenge = try requiredStringOrBase64(initResponse["c"], field: "c")
        Self.logger.info("SRP challenge received: protocol=\(passwordProtocol, privacy: .public), iterations=\(iterations), saltBytes=\(salt.count), serverKeyBytes=\(serverPublicKey.count)")
        logHandler?.record("SRP: challenge received (\(passwordProtocol), \(iterations) iterations)")
        let M1 = try srp.processChallenge(
            salt: salt,
            serverPublicKey: serverPublicKey,
            iterations: iterationCount,
            passwordProtocol: passwordProtocol
        )
        Self.logger.debug("SRP client proof computed; proof bytes=\(M1.count)")
        logHandler?.record("SRP: client proof computed; proof value hidden")

        let completeResponse = try await gsa.request(
            operation: "complete",
            parameters: [
                "c": .string(challenge),
                "M1": .data(M1),
                "u": .string(appleID)
            ]
        )
        Self.logStatus("complete", response: completeResponse)
        // GSA can return an error Status together with placeholder proof fields.
        // Surface Apple's actual rejection instead of mislabeling it as bad M2.
        try Self.rejectIfNeeded(completeResponse)

        guard let serverProof = try optionalData(completeResponse["M2"], field: "M2") else {
            Self.logger.error("SRP complete response is missing M2")
            throw SrpAuthenticationError.serverProofMissing
        }
        guard try srp.verifyServerProof(serverProof) else {
            Self.logger.error("SRP server proof verification failed; received bytes=\(serverProof.count)")
            throw SrpAuthenticationError.serverProofRejected
        }
        Self.logger.notice("SRP server proof verified")
        logHandler?.record("SRP: server proof verified")
        guard let sessionKey = srp.sessionKey else {
            throw SrpError.challengeNotProcessed
        }

        return SrpAuthenticationResult(response: completeResponse, sessionKey: sessionKey)
    }

    private static func rejectIfNeeded(_ response: [String: PropertyListValue]) throws {
        let status: [String: PropertyListValue]
        if case .dictionary(let nested)? = response["Status"] {
            status = nested
        } else {
            status = response
        }
        guard case .integer(let code)? = status["ec"], code != 0 else { return }
        let message: String?
        if case .string(let value)? = status["em"], !value.isEmpty {
            message = value
        } else {
            message = nil
        }
        logger.error("GSA rejected SRP exchange: ec=\(code)")
        throw SrpAuthenticationError.serverRejected(code, message)
    }

    private static func logStatus(_ operation: String, response: [String: PropertyListValue]) {
        let status: [String: PropertyListValue]
        if case .dictionary(let nested)? = response["Status"] {
            status = nested
        } else {
            status = response
        }
        if case .integer(let code)? = status["ec"] {
            logger.info("GSA \(operation, privacy: .public) response: ec=\(code)")
        } else {
            logger.info("GSA \(operation, privacy: .public) response: no status error code")
        }
    }

    /// Pulls the Xcode token from `spd`, or asks GSA if it is missing.
    public func xcodeAppToken(
        using gsa: any GSARequesting,
        postSRP: FortivaPostSRPResponse
    ) async throws -> String {
        try await xcodeAppTokenInfo(using: gsa, postSRP: postSRP).token
    }

    /// Like `xcodeAppToken`, but also returns the expiry Apple sent.
    public func xcodeAppTokenInfo(
        using gsa: any GSARequesting,
        postSRP: FortivaPostSRPResponse
    ) async throws -> XcodeAppToken {
        if let token = postSRP.xcodeAppTokenInfo { return token }

        guard let dsid = postSRP.dsid,
              let idmsToken = postSRP.idmsToken,
              let challenge = dataValue(postSRP.securePayload["c"]),
              let sk = dataValue(postSRP.securePayload["sk"]),
              sk.count == 32 else {
            throw SrpAuthenticationError.missingAppTokenMaterial
        }

        let app = XcodeAppToken.app
        var checksumInput = Data("apptokens".utf8)
        checksumInput.append(Data(dsid.utf8))
        checksumInput.append(Data(app.utf8))
        let checksum = FortivaPostSRPResponse.hmacSHA256(key: sk, message: checksumInput)
        let response = try await gsa.request(
            operation: "apptokens",
            parameters: [
                "u": .string(dsid),
                "app": .array([.string(app)]),
                "c": .data(challenge),
                "t": .string(idmsToken),
                "checksum": .data(checksum)
            ]
        )

        let status = response["Status"]?.dictionaryValue
        let resultCode = integer(status?["ec"])
        if let resultCode, resultCode != 0 {
            if resultCode == -22411 {
                throw SrpAuthenticationError.appTokenRejected(resultCode)
            }
            throw SrpAuthenticationError.appTokenRejected(resultCode)
        }
        guard case .data(let encryptedToken)? = response["et"] else {
            throw SrpAuthenticationError.appTokenMissing
        }
        let tokenPayload = try decryptAppToken(encryptedToken, key: sk)
        let plistData = Self.addPlistWrapperIfNeeded(tokenPayload)
        guard let root = try? PropertyListSerialization.propertyList(from: plistData, options: [], format: nil),
              let dictionary = root as? [String: Any],
              let tokenRoot = dictionary["t"] as? [String: Any],
              let appInfo = tokenRoot[app] as? [String: Any],
              let token = appInfo["token"] as? String,
              !token.isEmpty else {
            throw SrpAuthenticationError.appTokenMissing
        }
        return XcodeAppToken(token: token, expiresAt: XcodeAppToken.expiry(from: appInfo["expiry"]))
    }

    private func requiredString(_ value: PropertyListValue?, field: String) throws -> String {
        guard let value else { throw SrpAuthenticationError.missingField(field) }
        guard case .string(let string) = value, !string.isEmpty else {
            throw SrpAuthenticationError.invalidField(field)
        }
        return string
    }

    private func requiredStringOrBase64(_ value: PropertyListValue?, field: String) throws -> String {
        guard let value else { throw SrpAuthenticationError.missingField(field) }
        switch value {
        case .string(let string) where !string.isEmpty:
            return string
        case .data(let data):
            return data.base64EncodedString()
        default:
            throw SrpAuthenticationError.invalidField(field)
        }
    }

    private func requiredData(_ value: PropertyListValue?, field: String) throws -> Data {
        guard let value else { throw SrpAuthenticationError.missingField(field) }
        switch value {
        case .data(let data):
            guard !data.isEmpty else { throw SrpAuthenticationError.invalidField(field) }
            return data
        case .string(let string):
            guard let data = Data(base64Encoded: string), !data.isEmpty else {
                throw SrpAuthenticationError.invalidField(field)
            }
            return data
        default:
            throw SrpAuthenticationError.invalidField(field)
        }
    }

    private func optionalData(_ value: PropertyListValue?, field: String) throws -> Data? {
        guard let value else { return nil }
        switch value {
        case .data(let data): return data
        case .string(let string):
            guard let data = Data(base64Encoded: string) else {
                throw SrpAuthenticationError.invalidField(field)
            }
            return data
        default:
            throw SrpAuthenticationError.invalidField(field)
        }
    }

    private func requiredInteger(_ value: PropertyListValue?, field: String) throws -> Int64 {
        guard let value else { throw SrpAuthenticationError.missingField(field) }
        switch value {
        case .integer(let number): return number
        case .real(let number) where number.isFinite && number.rounded(.towardZero) == number:
            guard let integer = Int64(exactly: number) else {
                throw SrpAuthenticationError.invalidField(field)
            }
            return integer
        default:
            throw SrpAuthenticationError.invalidField(field)
        }
    }

    private func dataValue(_ value: PropertyListValue?) -> Data? {
        switch value {
        case .data(let data): return data
        case .string(let string): return Data(base64Encoded: string) ?? Data(string.utf8)
        default: return nil
        }
    }

    private func integer(_ value: PropertyListValue?) -> Int64? {
        switch value {
        case .integer(let value): return value
        case .real(let value) where value.isFinite: return Int64(exactly: value)
        default: return nil
        }
    }

    private func decryptAppToken(_ data: Data, key: Data) throws -> Data {
        guard data.count >= 35, data.prefix(3).elementsEqual(Data("XYZ".utf8)) else {
            throw SrpAuthenticationError.invalidEncryptedAppToken
        }
        let nonceData = data.subdata(in: 3..<19)
        let ciphertext = data.subdata(in: 19..<(data.count - 16))
        let tag = data.suffix(16)
        do {
            let nonce = try AES.GCM.Nonce(data: nonceData)
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            return try AES.GCM.open(
                box,
                using: SymmetricKey(data: key),
                authenticating: Data("XYZ".utf8)
            )
        } catch {
            throw SrpAuthenticationError.appTokenDecryptionFailed
        }
    }

    private static func addPlistWrapperIfNeeded(_ data: Data) -> Data {
        let text = String(decoding: data, as: UTF8.self)
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("<?xml") || data.starts(with: Array("bplist".utf8)) {
            return data
        }
        var wrapped = Data("<?xml version='1.0' encoding='UTF-8'?>\n<!DOCTYPE plist PUBLIC '-//Apple//DTD PLIST 1.0//EN' 'http://www.apple.com/DTDs/PropertyList-1.0.dtd'>\n<plist version='1.0'>\n".utf8)
        wrapped.append(data)
        wrapped.append(Data("\n</plist>".utf8))
        return wrapped
    }
}

private extension PropertyListValue {
    var dictionaryValue: [String: PropertyListValue]? {
        guard case .dictionary(let value) = self else { return nil }
        return value
    }
}
