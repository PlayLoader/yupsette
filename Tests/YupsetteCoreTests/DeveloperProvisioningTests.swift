import Foundation
import XCTest
@testable import YupsetteCore

final class DeveloperProvisioningTests: XCTestCase {
    override func tearDown() {
        PortalStub.reset()
        super.tearDown()
    }

    func testEnsureDeviceReusesExistingRegistration() async throws {
        PortalStub.responses["ios/listDevices.action"] = [
            "resultCode": 0,
            "devices": [["deviceId": "D1", "name": "iPad", "deviceNumber": "00008101-000C508834F3A01E"]]
        ]
        let device = try await client().ensureDevice(name: "iPad", udid: "00008101-000c508834f3a01e", teamID: "TEAM123456")

        XCTAssertEqual(device, RegisteredDevice(udid: "00008101-000C508834F3A01E", name: "iPad", deviceID: "D1"))
        XCTAssertEqual(PortalStub.actions, ["ios/listDevices.action"])
    }

    func testEnsureDeviceRegistersMissingDevice() async throws {
        PortalStub.responses["ios/listDevices.action"] = ["resultCode": 0, "devices": [Any]()]
        PortalStub.responses["ios/addDevice.action"] = [
            "resultCode": 0,
            "device": ["deviceId": "D2", "name": "iPad", "deviceNumber": "UDID-2"]
        ]
        let device = try await client().ensureDevice(name: "iPad", udid: "UDID-2", teamID: "TEAM123456")

        XCTAssertEqual(device.deviceID, "D2")
        XCTAssertEqual(PortalStub.actions, ["ios/listDevices.action", "ios/addDevice.action"])
        let body = try XCTUnwrap(PortalStub.bodies.last)
        XCTAssertEqual(body["deviceNumber"] as? String, "UDID-2")
        XCTAssertEqual(body["name"] as? String, "iPad")
        XCTAssertEqual(body["teamId"] as? String, "TEAM123456")
    }

    func testAddAppIDSanitizesNameAndReadsFeatures() async throws {
        PortalStub.responses["ios/addAppId.action"] = [
            "resultCode": 0,
            "appId": [
                "appIdId": "A1",
                "identifier": "com.example.app.TEAM123456",
                "name": "SideStore Nightly",
                "features": ["APG3427HIY": false]
            ]
        ]
        let appID = try await client().addAppID(
            bundleIdentifier: "com.example.app.TEAM123456",
            name: "SideStore (Nightly)!",
            teamID: "TEAM123456"
        )

        XCTAssertEqual(appID.id, "A1")
        XCTAssertFalse(appID.appGroupsEnabled)
        let body = try XCTUnwrap(PortalStub.bodies.last)
        XCTAssertEqual(body["identifier"] as? String, "com.example.app.TEAM123456")
        XCTAssertEqual(body["name"] as? String, "SideStore Nightly")
    }

    func testEnableAppGroupsAndAssign() async throws {
        PortalStub.responses["ios/updateAppId.action"] = [
            "resultCode": 0,
            "appId": ["appIdId": "A1", "identifier": "com.example.app", "name": "App", "features": ["APG3427HIY": true]]
        ]
        PortalStub.responses["ios/addApplicationGroup.action"] = [
            "resultCode": 0,
            "applicationGroup": ["applicationGroup": "G1", "identifier": "group.com.example.app", "name": "App Group"]
        ]
        PortalStub.responses["ios/assignApplicationGroupToAppId.action"] = ["resultCode": 0]

        let developer = client()
        let original = DeveloperAppID(id: "A1", bundleIdentifier: "com.example.app", name: "App")
        let updated = try await developer.updateAppID(
            original,
            features: [DeveloperFeature.appGroups: .boolean(true)],
            teamID: "TEAM123456"
        )
        XCTAssertTrue(updated.appGroupsEnabled)

        let group = try await developer.addAppGroup(identifier: "group.com.example.app", name: "App Group", teamID: "TEAM123456")
        XCTAssertEqual(group, DeveloperAppGroup(id: "G1", identifier: "group.com.example.app", name: "App Group"))

        try await developer.assignAppGroups([group], to: updated, teamID: "TEAM123456")

        let bodies = PortalStub.bodies
        XCTAssertEqual(bodies[0]["appIdId"] as? String, "A1")
        XCTAssertEqual(bodies[0]["APG3427HIY"] as? Bool, true)
        XCTAssertEqual(bodies[2]["appIdId"] as? String, "A1")
        XCTAssertEqual(bodies[2]["applicationGroups"] as? [String], ["G1"])
    }

    func testListAppGroupsAndDeleteAppID() async throws {
        PortalStub.responses["ios/listApplicationGroups.action"] = [
            "resultCode": 0,
            "applicationGroupList": [
                ["applicationGroup": "G1", "identifier": "group.one", "name": "One"],
                ["name": "missing identifier"]
            ]
        ]
        PortalStub.responses["ios/deleteAppId.action"] = ["resultCode": 0]

        let developer = client()
        let groups = try await developer.listAppGroups(teamID: "TEAM123456")
        XCTAssertEqual(groups.map(\.id), ["G1"])

        try await developer.deleteAppID(DeveloperAppID(id: "A9", bundleIdentifier: "com.example.old", name: "Old"), teamID: "TEAM123456")
        XCTAssertEqual(PortalStub.bodies.last?["appIdId"] as? String, "A9")
    }

    func testAppleErrorIsReported() async throws {
        PortalStub.responses["ios/addAppId.action"] = [
            "resultCode": 9401,
            "userString": "You have reached the App ID limit."
        ]
        do {
            _ = try await client().addAppID(bundleIdentifier: "com.example.app", name: "App", teamID: "TEAM123456")
            XCTFail("expected an error")
        } catch let error as DeveloperCoreError {
            guard case .requestFailed(_, let message) = error else { return XCTFail("\(error)") }
            XCTAssertTrue(message.contains("App ID limit"))
        }
    }

    func testAppIDWithoutAppleIDIsRejectedLocally() async throws {
        do {
            try await client().deleteAppID(DeveloperAppID(id: nil, bundleIdentifier: "com.example.app", name: "App"), teamID: "T")
            XCTFail("expected an error")
        } catch {
            XCTAssertTrue(PortalStub.actions.isEmpty)
        }
    }

    func testCertificatesReportMachineAndRevokeBySerial() async throws {
        PortalStub.responses["ios/listAllDevelopmentCerts.action"] = [
            "resultCode": 0,
            "certificates": [
                ["certificateId": "C1", "serialNumber": "ABC123", "machineName": "PlayLoader", "machineId": "M1"],
                ["certificateId": "C2", "serialNumber": "DEF456", "machineName": "Mac"]
            ]
        ]
        PortalStub.responses["ios/revokeDevelopmentCert.action"] = ["resultCode": 0]

        let developer = client()
        let certificates = try await developer.listDevelopmentCertificates(teamID: "TEAM123456")
        XCTAssertEqual(certificates.map(\.machineName), ["PlayLoader", "Mac"])
        XCTAssertEqual(certificates.first?.machineID, "M1")

        try await developer.revokeDevelopmentCertificate(certificates[0], teamID: "TEAM123456")
        XCTAssertEqual(PortalStub.actions.last, "ios/revokeDevelopmentCert.action")
        XCTAssertEqual(PortalStub.bodies.last?["serialNumber"] as? String, "ABC123")
    }

    func testRevokeWithoutSerialIsRejectedLocally() async throws {
        do {
            try await client().revokeDevelopmentCertificate(DevelopmentCertificate(id: "C1"), teamID: "TEAM123456")
            XCTFail("expected an error")
        } catch {
            XCTAssertTrue(PortalStub.actions.isEmpty)
        }
    }

    private func client() -> DeveloperServicesClient {
        DeveloperServicesClient(
            session: AppleSession(
                appleID: "user@example.com",
                dsid: "1",
                sessionToken: "token",
                userID: "user",
                deviceID: "device",
                expiresAt: .distantFuture
            ),
            anisetteProvider: StaticAnisette(),
            urlSession: PortalStub.session()
        )
    }
}

private struct StaticAnisette: AnisetteProvider {
    func fetch(forceRefresh: Bool) async throws -> AnisetteHeaders {
        AnisetteHeaders(values: ["X-Apple-I-MD-M": "machine", "X-Apple-I-MD": "otp"])
    }
}

private final class PortalStub: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var stubbed: [String: [String: Any]] = [:]
    nonisolated(unsafe) private static var recorded: [(action: String, body: [String: Any])] = []

    static var responses: [String: [String: Any]] {
        get { lock.withLock { stubbed } }
        set { lock.withLock { stubbed = newValue } }
    }

    static var actions: [String] { lock.withLock { recorded.map(\.action) } }
    static var bodies: [[String: Any]] { lock.withLock { recorded.map(\.body) } }

    static func reset() {
        lock.withLock {
            stubbed = [:]
            recorded = []
        }
    }

    static func session() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [PortalStub.self]
        return URLSession(configuration: configuration)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let path = request.url?.path ?? ""
        let action = path.components(separatedBy: "/QH65B2/").last ?? path
        let bodyData = request.httpBody ?? request.httpBodyStream.map(Self.read) ?? Data()
        let body = (try? PropertyListSerialization.propertyList(from: bodyData, format: nil)) as? [String: Any] ?? [:]
        let payload = Self.lock.withLock { () -> [String: Any] in
            recordedAppend(action: action, body: body)
            return Self.stubbed[action] ?? ["resultCode": 0]
        }
        let data = (try? PropertyListSerialization.data(fromPropertyList: payload, format: .xml, options: 0)) ?? Data()
        let response = HTTPURLResponse(
            url: request.url!,
            statusCode: 200,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": "text/x-xml-plist"]
        )!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    private func recordedAppend(action: String, body: [String: Any]) {
        Self.recorded.append((action, body))
    }

    private static func read(_ stream: InputStream) -> Data {
        stream.open()
        defer { stream.close() }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            guard count > 0 else { break }
            data.append(buffer, count: count)
        }
        return data
    }
}
