import CommonCrypto
import Foundation

public enum FortivaResponseError: Error, Sendable, Equatable {
    case missingSessionKey
    case missingEncryptedPayload
    case invalidEncryptedPayload
    case decryptionFailed(Int32)
    case malformedPropertyList
}

/// Decrypted fields from GSA's encrypted `spd` response.
public struct FortivaPostSRPResponse: Sendable {
    public let status: [String: PropertyListValue]
    public let securePayload: [String: PropertyListValue]

    public var dsid: String? {
        string(in: securePayload, keys: ["adsid", "dsid"]) ?? string(in: status, keys: ["dsid"])
    }

    public var idmsToken: String? {
        string(in: securePayload, keys: ["GsIdmsToken", "idmsToken"])
            ?? string(in: status, keys: ["idmsToken"])
    }

    public var authType: String? {
        string(in: status, keys: ["au"])
            ?? string(in: securePayload, keys: ["au", "authmode"])
    }

    public var requiresTwoFactor: Bool {
        let statusCode = integer(in: status, keys: ["hsc"])
        let payloadCode = integer(in: securePayload, keys: ["status-code"])
        let typeRequiresTwoFactor = [
            "secondaryAuth", "trustedDeviceSecondaryAuth", "smsSecondaryAuth"
        ].contains(authType ?? "") || authType?.contains("SecondaryAuth") == true
        return statusCode == 409 || payloadCode == 409 || typeRequiresTwoFactor
    }

    public var xcodeAppToken: String? {
        xcodeAppTokenInfo?.token
    }

    /// The Xcode token from `spd`, with the expiry Apple sent for it.
    public var xcodeAppTokenInfo: XcodeAppToken? {
        guard case .dictionary(let tokenMap)? = securePayload["t"],
              case .dictionary(let tokenInfo)? = tokenMap[XcodeAppToken.app],
              let token = string(in: tokenInfo, keys: ["token"]) else {
            return nil
        }
        return XcodeAppToken(token: token, expiresAt: integer(in: tokenInfo, keys: ["expiry"]).flatMap(XcodeAppToken.date(fromExpiry:)))
    }

    private init(status: [String: PropertyListValue], securePayload: [String: PropertyListValue]) {
        self.status = status
        self.securePayload = securePayload
    }

    public static func decode(
        response: [String: PropertyListValue],
        sessionKey: Data
    ) throws -> FortivaPostSRPResponse {
        guard sessionKey.count == 32 else { throw FortivaResponseError.missingSessionKey }
        guard case .data(let encrypted)? = response["spd"] else {
            throw FortivaResponseError.missingEncryptedPayload
        }
        guard encrypted.count >= 16, encrypted.count.isMultiple(of: 16) else {
            throw FortivaResponseError.invalidEncryptedPayload
        }

        let encryptionKey = Self.hmacSHA256(key: sessionKey, message: Data("extra data key:".utf8))
        let ivKey = Self.hmacSHA256(key: sessionKey, message: Data("extra data iv:".utf8))
        let iv = Data(ivKey.prefix(16))
        let decrypted = try Self.decryptAES256CBC(encrypted, key: encryptionKey, iv: iv)
        let plistData = Self.addPlistWrapperIfNeeded(decrypted)
        guard let root = try? PropertyListSerialization.propertyList(from: plistData, options: [], format: nil),
              let dictionary = root as? [String: Any] else {
            throw FortivaResponseError.malformedPropertyList
        }
        var securePayload: [String: PropertyListValue] = [:]
        for (key, value) in dictionary {
            guard let converted = PropertyListValue(foundationObject: value) else {
                throw FortivaResponseError.malformedPropertyList
            }
            securePayload[key] = converted
        }

        let status: [String: PropertyListValue]
        if case .dictionary(let value)? = response["Status"] {
            status = value
        } else {
            status = [:]
        }
        return FortivaPostSRPResponse(status: status, securePayload: securePayload)
    }

    static func hmacSHA256(key: Data, message: Data) -> Data {
        var result = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        result.withUnsafeMutableBufferPointer { output in
            key.withUnsafeBytes { keyBuffer in
                message.withUnsafeBytes { messageBuffer in
                    CCHmac(
                        CCHmacAlgorithm(kCCHmacAlgSHA256),
                        keyBuffer.baseAddress,
                        key.count,
                        messageBuffer.baseAddress,
                        message.count,
                        output.baseAddress
                    )
                }
            }
        }
        return Data(result)
    }

    private static func decryptAES256CBC(_ data: Data, key: Data, iv: Data) throws -> Data {
        guard key.count == kCCKeySizeAES256, iv.count == kCCBlockSizeAES128 else {
            throw FortivaResponseError.invalidEncryptedPayload
        }
        var output = [UInt8](repeating: 0, count: data.count + kCCBlockSizeAES128)
        var moved = 0
        let status = output.withUnsafeMutableBufferPointer { outputBuffer in
            key.withUnsafeBytes { keyBuffer in
                iv.withUnsafeBytes { ivBuffer in
                    data.withUnsafeBytes { inputBuffer in
                        CCCrypt(
                            CCOperation(kCCDecrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyBuffer.baseAddress,
                            key.count,
                            ivBuffer.baseAddress,
                            inputBuffer.baseAddress,
                            data.count,
                            outputBuffer.baseAddress,
                            outputBuffer.count,
                            &moved
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess else { throw FortivaResponseError.decryptionFailed(status) }
        return Data(output.prefix(moved))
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

    private func string(
        in dictionary: [String: PropertyListValue],
        keys: [String]
    ) -> String? {
        for key in keys {
            switch dictionary[key] {
            case .some(.string(let value)): return value
            case .some(.data(let data)):
                if let value = String(data: data, encoding: .utf8) { return value }
                return data.base64EncodedString()
            default: continue
            }
        }
        return nil
    }

    private func integer(
        in dictionary: [String: PropertyListValue],
        keys: [String]
    ) -> Int64? {
        for key in keys {
            switch dictionary[key] {
            case .some(.integer(let value)): return value
            case .some(.real(let value)) where value.isFinite:
                return Int64(exactly: value)
            default: continue
            }
        }
        return nil
    }
}
