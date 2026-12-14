import CommonCrypto
import Foundation
import XCTest
@testable import YupsetteCore

final class AuthUtilityTests: XCTestCase {
    func testAnisetteHeaderLookupIgnoresCase() {
        let headers = AnisetteHeaders(values: ["X-Apple-I-MD-M": "metadata"])

        XCTAssertEqual(headers["x-apple-i-md-m"], "metadata")
    }

    func testAnisetteMetadataUsesExpectedFixedValues() {
        let metadata = AnisetteHeaders.metadata(
            userID: "user",
            deviceID: "device",
            now: Date(timeIntervalSince1970: 0)
        )

        XCTAssertEqual(metadata["X-Apple-I-Client-Time"], "1970-01-01T00:00:00Z")
        XCTAssertEqual(metadata["X-Apple-I-TimeZone"], "UTC")
        XCTAssertEqual(metadata["X-Apple-I-MD-LU"], Data("user".utf8).base64EncodedString())
        XCTAssertEqual(metadata["X-Mme-Device-Id"], "device")
    }

    func testSessionExpiredDetectorRecognizesStatusCodeAndMessage() {
        XCTAssertTrue(SessionExpiredDetector.isExpired(httpStatus: 401, resultCode: nil, userMessage: nil))
        XCTAssertTrue(SessionExpiredDetector.isExpired(httpStatus: 200, resultCode: -22406, userMessage: nil))
        XCTAssertTrue(SessionExpiredDetector.isExpired(httpStatus: 200, resultCode: nil, userMessage: "Please sign in again"))
        XCTAssertFalse(SessionExpiredDetector.isExpired(httpStatus: 200, resultCode: nil, userMessage: "Request completed"))
    }

    func testPropertyListValueRoundTripsNestedValues() throws {
        let original = PropertyListValue.dictionary([
            "enabled": .boolean(true),
            "count": .integer(3),
            "items": .array([.string("hello")])
        ])

        let decoded = try XCTUnwrap(PropertyListValue(foundationObject: original.foundationObject))

        XCTAssertEqual(decoded, original)
    }

    func testPostSRPDecodeRejectsMissingAndMalformedPayloads() {
        XCTAssertThrowsError(try FortivaPostSRPResponse.decode(response: [:], sessionKey: Data())) { error in
            XCTAssertEqual(error as? FortivaResponseError, .missingSessionKey)
        }

        let key = Data(repeating: 1, count: 32)
        XCTAssertThrowsError(try FortivaPostSRPResponse.decode(response: [:], sessionKey: key)) { error in
            XCTAssertEqual(error as? FortivaResponseError, .missingEncryptedPayload)
        }

        let response: [String: PropertyListValue] = ["spd": .data(Data(repeating: 0, count: 15))]
        XCTAssertThrowsError(try FortivaPostSRPResponse.decode(response: response, sessionKey: key)) { error in
            XCTAssertEqual(error as? FortivaResponseError, .invalidEncryptedPayload)
        }
    }

    func testTwoFactorOnlyFromStatus() throws {
        let noTwoFactor = try postSRP(status: ["hsc": .integer(200)], payload: ["status-code": .integer(409), "au": .string("secondaryAuth"), "authmode": .string("trustedDeviceSecondaryAuth")])
        XCTAssertFalse(noTwoFactor.requiresTwoFactor)

        let repair = try postSRP(status: ["hsc": .integer(200), "au": .string("repair")])
        XCTAssertFalse(repair.requiresTwoFactor)

        let device = try postSRP(status: ["hsc": .integer(409), "au": .string("trustedDeviceSecondaryAuth")])
        XCTAssertTrue(device.requiresTwoFactor)
        XCTAssertFalse(device.usesSMS)

        let sms = try postSRP(status: ["hsc": .integer(409), "au": .string("secondaryAuth")])
        XCTAssertTrue(sms.requiresTwoFactor)
        XCTAssertTrue(sms.usesSMS)

        let pushed = try postSRP(status: ["hsc": .integer(409)])
        XCTAssertTrue(pushed.requiresTwoFactor)
        XCTAssertFalse(pushed.usesSMS)
    }

    private func postSRP(
        status: [String: PropertyListValue],
        payload: [String: PropertyListValue] = [:]
    ) throws -> FortivaPostSRPResponse {
        let key = Data(repeating: 7, count: 32)
        var plist: [String: Any] = ["adsid": "1", "GsIdmsToken": "t"]
        for (name, value) in payload {
            switch value {
            case .integer(let number): plist[name] = number
            case .string(let text): plist[name] = text
            default: break
            }
        }
        let clear = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        let encryptionKey = FortivaPostSRPResponse.hmacSHA256(key: key, message: Data("extra data key:".utf8))
        let iv = FortivaPostSRPResponse.hmacSHA256(key: key, message: Data("extra data iv:".utf8)).prefix(16)
        var output = [UInt8](repeating: 0, count: clear.count + kCCBlockSizeAES128)
        var moved = 0
        let result = encryptionKey.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                clear.withUnsafeBytes { input in
                    CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
                            keyBytes.baseAddress, encryptionKey.count, ivBytes.baseAddress,
                            input.baseAddress, clear.count, &output, output.count, &moved)
                }
            }
        }
        XCTAssertEqual(result, CCCryptorStatus(kCCSuccess))
        return try FortivaPostSRPResponse.decode(
            response: ["Status": .dictionary(status), "spd": .data(Data(output.prefix(moved)))],
            sessionKey: key
        )
    }
}

final class XcodeAppTokenTests: XCTestCase {
    func testExpiryInMillisecondsAndSeconds() {
        let expected = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertEqual(XcodeAppToken.date(fromExpiry: 1_800_000_000_000), expected)
        XCTAssertEqual(XcodeAppToken.date(fromExpiry: 1_800_000_000), expected)
        XCTAssertNil(XcodeAppToken.date(fromExpiry: 0))
    }

    func testExpiryFromDecryptedTokenPlist() {
        let expected = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertEqual(XcodeAppToken.expiry(from: NSNumber(value: 1_800_000_000_000)), expected)
        XCTAssertEqual(XcodeAppToken.expiry(from: "1800000000000"), expected)
        XCTAssertNil(XcodeAppToken.expiry(from: nil))
    }
}
