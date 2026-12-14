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
