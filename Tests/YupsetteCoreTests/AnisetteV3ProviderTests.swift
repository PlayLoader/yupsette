import Foundation
import XCTest
@testable import YupsetteCore

final class AnisetteV3ProviderTests: XCTestCase {
    private let server = URL(string: "https://ani.example")!

    func testProvisionsOnceAndReturnsFullHeaders() async throws {
        let fake = FakeV3Server()
        let store = InMemoryAnisetteV3StateStore()
        let provider = try RemoteAnisetteV3Provider(server: server, stateStore: store, networking: fake)

        let headers = try await provider.fetch()
        let state = try await store.load()
        let saved = try XCTUnwrap(state)

        XCTAssertEqual(saved.identifier.count, 16)
        XCTAssertEqual(saved.adiPB, FakeV3Server.adiPB)
        XCTAssertEqual(fake.socketMessages, [
            ["identifier": saved.identifier.base64EncodedString()],
            ["spim": "c3BpbQ=="],
            ["ptm": "cHRt", "tk": "dGs="]
        ])
        XCTAssertEqual(fake.startRequestBody?["Request"] as? [String: String], [:])
        XCTAssertEqual(fake.finishRequestBody?["Request"] as? [String: String], ["cpim": "Y3BpbQ=="])
        XCTAssertEqual(fake.socketURL?.absoluteString, "wss://ani.example/v3/provisioning_session")

        for request in fake.appleRequests {
            XCTAssertEqual(request.value(forHTTPHeaderField: "X-Mme-Device-Id"), saved.deviceID)
            XCTAssertEqual(request.value(forHTTPHeaderField: "X-Apple-I-MD-LU"), saved.localUserID)
            XCTAssertEqual(request.value(forHTTPHeaderField: "X-MMe-Client-Info"), FakeV3Server.clientInfo)
            XCTAssertEqual(request.value(forHTTPHeaderField: "User-Agent"), FakeV3Server.userAgent)
            XCTAssertEqual(request.value(forHTTPHeaderField: "Content-Type"), "text/x-xml-plist")
        }
        XCTAssertEqual(fake.appleRequests.map(\.httpMethod), ["GET", "POST", "POST"])

        XCTAssertEqual(fake.getHeadersBodies.last, [
            "identifier": saved.identifier.base64EncodedString(),
            "adi_pb": FakeV3Server.adiPB.base64EncodedString()
        ])
        XCTAssertEqual(headers["X-Apple-I-MD"], "otp")
        XCTAssertEqual(headers["X-Apple-I-MD-M"], "machine")
        XCTAssertEqual(headers["X-Apple-I-MD-RINFO"], "17106176")
        XCTAssertEqual(headers["X-Mme-Device-Id"], saved.deviceID)
        XCTAssertEqual(headers["X-Apple-I-MD-LU"], saved.localUserID)
        XCTAssertEqual(headers["X-MMe-Client-Info"], FakeV3Server.clientInfo)
        XCTAssertEqual(headers["X-Apple-I-SRL-NO"], "0")
        XCTAssertEqual(headers["X-Apple-I-TimeZone"], "UTC")
        XCTAssertEqual(headers["X-Apple-Locale"], "en_US")
        XCTAssertNotNil(headers["X-Apple-I-Client-Time"])

        _ = try await provider.fetch()
        XCTAssertEqual(fake.socketCount, 1, "a provisioned identity is reused")
        XCTAssertEqual(fake.clientInfoCount, 1, "client info is cached")
    }

    func testStoredIdentityIsReusedAcrossProviders() async throws {
        let stored = AnisetteV3State(identifier: Data(repeating: 7, count: 16), adiPB: Data([1, 2, 3]))
        let fake = FakeV3Server()
        let provider = try RemoteAnisetteV3Provider(server: server, stateStore: InMemoryAnisetteV3StateStore(state: stored), networking: fake)

        _ = try await provider.fetch()

        XCTAssertEqual(fake.socketCount, 0)
        XCTAssertEqual(fake.getHeadersBodies.last?["adi_pb"], Data([1, 2, 3]).base64EncodedString())
    }

    func testReprovisionsWhenServerRejectsIdentity() async throws {
        let stored = AnisetteV3State(identifier: Data(repeating: 9, count: 16), adiPB: Data([1]))
        let store = InMemoryAnisetteV3StateStore(state: stored)
        let fake = FakeV3Server()
        fake.rejectAdiPB = Data([1])
        let provider = try RemoteAnisetteV3Provider(server: server, stateStore: store, networking: fake)

        let headers = try await provider.fetch()
        let state = try await store.load()

        XCTAssertEqual(headers["X-Apple-I-MD"], "otp")
        XCTAssertEqual(fake.socketCount, 1)
        XCTAssertEqual(state?.identifier, stored.identifier, "the identifier is kept, only the ADI data is replaced")
        XCTAssertEqual(state?.adiPB, FakeV3Server.adiPB)
    }

    func testServerProvisioningErrorIsReported() async throws {
        let fake = FakeV3Server()
        fake.failAt = "GiveStartProvisioningData"
        let provider = try RemoteAnisetteV3Provider(server: server, stateStore: InMemoryAnisetteV3StateStore(), networking: fake)

        do {
            _ = try await provider.fetch()
            XCTFail("expected provisioning to fail")
        } catch AnisetteV3Error.provisioningFailed(let detail) {
            XCTAssertEqual(detail, "StartProvisioningError: bad spim")
        }
    }

    func testAppleProvisioningStatusIsChecked() async throws {
        let fake = FakeV3Server()
        fake.appleErrorCode = -45061
        let store = InMemoryAnisetteV3StateStore()
        let provider = try RemoteAnisetteV3Provider(server: server, stateStore: store, networking: fake)

        do {
            _ = try await provider.fetch()
            XCTFail("expected provisioning to fail")
        } catch AnisetteV3Error.appleProvisioningFailed(let detail) {
            XCTAssertEqual(detail, "Provisioning failed (-45061)")
        }
        let state = try await store.load()
        XCTAssertEqual(state?.isProvisioned, false)
    }

    func testSilentServerTimesOut() async throws {
        let fake = FakeV3Server()
        fake.silent = true
        let provider = try RemoteAnisetteV3Provider(server: server, stateStore: InMemoryAnisetteV3StateStore(), networking: fake, timeout: 0.2)

        do {
            _ = try await provider.fetch()
            XCTFail("expected a timeout")
        } catch AnisetteV3Error.timedOut {
        }
    }

    func testConcurrentFetchesProvisionOnce() async throws {
        let fake = FakeV3Server()
        let provider = try RemoteAnisetteV3Provider(server: server, stateStore: InMemoryAnisetteV3StateStore(), networking: fake)

        async let first = provider.fetch()
        async let second = provider.fetch()
        _ = try await (first, second)

        XCTAssertEqual(fake.socketCount, 1)
    }

    func testRequiresHTTPS() {
        XCTAssertThrowsError(try RemoteAnisetteV3Provider(server: URL(string: "http://ani.example")!, stateStore: InMemoryAnisetteV3StateStore()))
    }

    func testIdentityFormats() {
        let state = AnisetteV3State(identifier: Data((0..<16).map { UInt8($0) }))

        XCTAssertEqual(state.deviceID, "00010203-0405-0607-0809-0A0B0C0D0E0F")
        XCTAssertEqual(state.localUserID, "be45cb2605bf36bebde684841a28f0fd43c69850a3dce5fedba69928ee3a8991")
        XCTAssertFalse(state.isProvisioned)
    }

    func testLiveServer() async throws {
        guard let address = ProcessInfo.processInfo.environment["YUPSETTE_LIVE_ANISETTE_V3"], let url = URL(string: address) else {
            throw XCTSkip("set YUPSETTE_LIVE_ANISETTE_V3 to a v3 server to run")
        }
        let store = InMemoryAnisetteV3StateStore()
        let provider = try RemoteAnisetteV3Provider(server: url, stateStore: store)

        let first = try await provider.fetch()
        let second = try await RemoteAnisetteV3Provider(server: url, stateStore: store).fetch()

        XCTAssertNotNil(first["X-Apple-I-MD"])
        XCTAssertEqual(first["X-Apple-I-MD-M"], second["X-Apple-I-MD-M"], "the same identity gives the same machine ID")

        if let other = ProcessInfo.processInfo.environment["YUPSETTE_LIVE_ANISETTE_V3_OTHER"].flatMap(URL.init(string:)) {
            let moved = try await RemoteAnisetteV3Provider(server: other, stateStore: store).fetch()
            XCTAssertEqual(moved["X-Apple-I-MD-M"], first["X-Apple-I-MD-M"], "the identity works on another v3 server")
            XCTAssertEqual(moved["X-Mme-Device-Id"], first["X-Mme-Device-Id"])
        }
    }
}

private final class FakeV3Server: AnisetteV3Networking, @unchecked Sendable {
    static let clientInfo = "<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>"
    static let userAgent = "akd/1.0 CFNetwork/808.1.4"
    static let adiPB = Data("provisioned".utf8)

    private let lock = NSLock()
    private var _appleRequests: [URLRequest] = []
    private var _getHeadersBodies: [[String: String]] = []
    private var _socketMessages: [[String: String]] = []
    private var _socketCount = 0
    private var _clientInfoCount = 0
    private var _socketURL: URL?
    private var _startBody: [String: Any]?
    private var _finishBody: [String: Any]?

    var failAt: String?
    var appleErrorCode: Int?
    var rejectAdiPB: Data?
    var silent = false

    var appleRequests: [URLRequest] { lock.withLock { _appleRequests } }
    var getHeadersBodies: [[String: String]] { lock.withLock { _getHeadersBodies } }
    var socketMessages: [[String: String]] { lock.withLock { _socketMessages } }
    var socketCount: Int { lock.withLock { _socketCount } }
    var clientInfoCount: Int { lock.withLock { _clientInfoCount } }
    var socketURL: URL? { lock.withLock { _socketURL } }
    var startRequestBody: [String: Any]? { lock.withLock { _startBody } }
    var finishRequestBody: [String: Any]? { lock.withLock { _finishBody } }

    func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        let url = request.url!
        let ok = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
        switch (url.host, url.path) {
        case ("ani.example", "/v3/client_info"):
            lock.withLock { _clientInfoCount += 1 }
            return (try json(["client_info": Self.clientInfo, "user_agent": Self.userAgent]), ok)
        case ("ani.example", "/v3/get_headers"):
            let body = try JSONSerialization.jsonObject(with: request.httpBody!) as! [String: String]
            lock.withLock { _getHeadersBodies.append(body) }
            if let reject = rejectAdiPB, body["adi_pb"] == reject.base64EncodedString() {
                return (try json(["result": "GetHeadersError", "message": "ADIError: -45061"]), ok)
            }
            return (try json(["result": "Headers", "X-Apple-I-MD": "otp", "X-Apple-I-MD-M": "machine", "X-Apple-I-MD-RINFO": "17106176"]), ok)
        case ("gsa.apple.com", "/grandslam/GsService2/lookup"):
            lock.withLock { _appleRequests.append(request) }
            return (try plist(["urls": ["midStartProvisioning": "https://gsa.apple.com/start", "midFinishProvisioning": "https://gsa.apple.com/finish"]]), ok)
        case ("gsa.apple.com", "/start"):
            let body = try PropertyListSerialization.propertyList(from: request.httpBody!, format: nil) as? [String: Any]
            lock.withLock { _appleRequests.append(request); _startBody = body }
            if let code = appleErrorCode {
                return (try plist(["Response": ["Status": ["ec": code, "em": "Provisioning failed"]]]), ok)
            }
            return (try plist(["Response": ["Status": ["ec": 0], "spim": "c3BpbQ=="]]), ok)
        case ("gsa.apple.com", "/finish"):
            let body = try PropertyListSerialization.propertyList(from: request.httpBody!, format: nil) as? [String: Any]
            lock.withLock { _appleRequests.append(request); _finishBody = body }
            return (try plist(["Response": ["Status": ["ec": 0], "ptm": "cHRt", "tk": "dGs="]]), ok)
        default:
            return (Data(), HTTPURLResponse(url: url, statusCode: 404, httpVersion: nil, headerFields: nil)!)
        }
    }

    func openSocket(_ url: URL) -> any AnisetteV3Socket {
        lock.withLock { _socketCount += 1; _socketURL = url }
        return FakeSocket(server: self)
    }

    fileprivate func received(_ text: String) -> [String: String]? {
        let message = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: String] ?? [:]
        lock.withLock { _socketMessages.append(message) }
        if message["identifier"] != nil {
            return failAt == "GiveStartProvisioningData"
                ? ["result": "StartProvisioningError", "message": "bad spim"]
                : ["result": "GiveStartProvisioningData"]
        }
        if message["spim"] != nil { return ["result": "GiveEndProvisioningData", "cpim": "Y3BpbQ=="] }
        if message["ptm"] != nil { return ["result": "ProvisioningSuccess", "adi_pb": Self.adiPB.base64EncodedString()] }
        return ["result": "InvalidIdentifier"]
    }

    private func json(_ object: Any) throws -> Data { try JSONSerialization.data(withJSONObject: object) }
    private func plist(_ object: Any) throws -> Data { try PropertyListSerialization.data(fromPropertyList: object, format: .xml, options: 0) }
}

private final class FakeSocket: AnisetteV3Socket, @unchecked Sendable {
    private let server: FakeV3Server
    private let lock = NSLock()
    private var outbox: [[String: String]] = [["result": "GiveIdentifier"]]
    private var closed = false

    init(server: FakeV3Server) { self.server = server }

    func send(_ text: String) async throws {
        if let reply = server.received(text) { lock.withLock { outbox.append(reply) } }
    }

    func receive() async throws -> String {
        while true {
            if server.silent {
                try await Task.sleep(nanoseconds: 10_000_000)
                if lock.withLock({ closed }) { throw URLError(.cancelled) }
                continue
            }
            if let next = lock.withLock({ outbox.isEmpty ? nil : outbox.removeFirst() }) {
                return String(decoding: try JSONSerialization.data(withJSONObject: next), as: UTF8.self)
            }
            try await Task.sleep(nanoseconds: 1_000_000)
        }
    }

    func close() { lock.withLock { closed = true } }
}
