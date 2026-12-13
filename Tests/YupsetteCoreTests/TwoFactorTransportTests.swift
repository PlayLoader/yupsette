import Foundation
import XCTest
@testable import YupsetteCore

final class TwoFactorTransportTests: XCTestCase {
    private let macClientInfo = "<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>"

    override func tearDown() {
        RecordingProtocol.reset()
        super.tearDown()
    }

    func testTrustedDeviceRequestUsesAnisetteClientInfo() async throws {
        let transport = TwoFactorTransport(
            anisetteProvider: FixedAnisette(values: [
                "X-MMe-Client-Info": macClientInfo,
                "X-Mme-Device-Id": "DEVICE",
                "X-Apple-I-MD-LU": "LOCALUSER"
            ]),
            urlSession: RecordingProtocol.session()
        )

        _ = try await transport.sendTrustedDeviceCode(dsid: "1", idmsToken: "token", userID: "user", deviceID: "fallback")

        let request = try XCTUnwrap(RecordingProtocol.requests.first)
        let expected = "<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.akd/3594.4.19)>"
        XCTAssertEqual(request.value(forHTTPHeaderField: "X-MMe-Client-Info"), expected)
        XCTAssertEqual(request.value(forHTTPHeaderField: "User-Agent"), "akd/1.0 CFNetwork/1410.0.3 Darwin/22.6.0")
        XCTAssertEqual(request.value(forHTTPHeaderField: "X-Mme-Device-Id"), "DEVICE")
        XCTAssertEqual(request.value(forHTTPHeaderField: "X-Apple-I-MD-LU"), "LOCALUSER")
    }

    func testExplicitClientInfoStillWins() async throws {
        let transport = TwoFactorTransport(
            anisetteProvider: FixedAnisette(values: ["X-MMe-Client-Info": macClientInfo]),
            clientInfo: "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>",
            userAgent: "custom",
            urlSession: RecordingProtocol.session()
        )

        _ = try await transport.sendTrustedDeviceCode(dsid: "1", idmsToken: "token", userID: "user", deviceID: "device")

        let request = try XCTUnwrap(RecordingProtocol.requests.first)
        XCTAssertEqual(
            request.value(forHTTPHeaderField: "X-MMe-Client-Info"),
            "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>"
        )
        XCTAssertEqual(request.value(forHTTPHeaderField: "User-Agent"), "custom")
    }
}

private struct FixedAnisette: AnisetteProvider {
    let values: [String: String]

    func fetch(forceRefresh: Bool) async throws -> AnisetteHeaders {
        AnisetteHeaders(values: values)
    }
}

private final class RecordingProtocol: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var recorded: [URLRequest] = []

    static var requests: [URLRequest] {
        lock.withLock { recorded }
    }

    static func reset() {
        lock.withLock { recorded = [] }
    }

    static func session() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [RecordingProtocol.self]
        return URLSession(configuration: configuration)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.lock.withLock { Self.recorded.append(request) }
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data())
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
