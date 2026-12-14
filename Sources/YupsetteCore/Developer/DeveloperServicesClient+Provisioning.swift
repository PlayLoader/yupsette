import Foundation

extension DeveloperServicesClient {
    // MARK: Devices

    public func listDevices(teamID: String) async throws -> [RegisteredDevice] {
        let response = try await transport.requestPlist(
            action: "ios/listDevices.action",
            parameters: ["DTDK_Platform": .string("ios")],
            requiresTeam: true,
            teamID: teamID
        )
        return try records(in: response, key: "devices").compactMap(RegisteredDevice.init(record:))
    }

    /// Registers a device. Apple counts every registration against the team's yearly device limit.
    public func registerDevice(name: String, udid: String, teamID: String) async throws -> RegisteredDevice {
        let response = try await transport.requestPlist(
            action: "ios/addDevice.action",
            parameters: [
                "deviceNumber": .string(udid),
                "name": .string(name),
                "DTDK_Platform": .string("ios")
            ],
            requiresTeam: true,
            teamID: teamID
        )
        guard let record = response.dictionary("device"), let device = RegisteredDevice(record: record) else {
            throw DeveloperCoreError.malformedResponse("addDevice did not return a device")
        }
        return device
    }

    /// Returns the existing registration for `udid`, registering the device only if it is missing.
    public func ensureDevice(name: String, udid: String, teamID: String) async throws -> RegisteredDevice {
        let devices = try await listDevices(teamID: teamID)
        if let device = devices.first(where: { $0.udid.caseInsensitiveCompare(udid) == .orderedSame }) {
            return device
        }
        return try await registerDevice(name: name, udid: udid, teamID: teamID)
    }

    // MARK: App IDs

    /// Creates an App ID. Free accounts can create a limited number of App IDs per week.
    public func addAppID(bundleIdentifier: String, name: String, teamID: String) async throws -> DeveloperAppID {
        let response = try await transport.requestPlist(
            action: "ios/addAppId.action",
            parameters: [
                "identifier": .string(bundleIdentifier),
                "name": .string(Self.appIDName(name))
            ],
            requiresTeam: true,
            teamID: teamID
        )
        return try decodeAppID(in: response, action: "addAppId")
    }

    /// Changes App ID capabilities, for example `[DeveloperFeature.appGroups: .boolean(true)]`.
    public func updateAppID(
        _ appID: DeveloperAppID,
        features: [String: PropertyListValue],
        teamID: String
    ) async throws -> DeveloperAppID {
        var parameters = features
        parameters["appIdId"] = .string(try Self.requireID(appID))
        let response = try await transport.requestPlist(
            action: "ios/updateAppId.action",
            parameters: parameters,
            requiresTeam: true,
            teamID: teamID
        )
        return try decodeAppID(in: response, action: "updateAppId")
    }

    public func deleteAppID(_ appID: DeveloperAppID, teamID: String) async throws {
        _ = try await transport.requestPlist(
            action: "ios/deleteAppId.action",
            parameters: ["appIdId": .string(try Self.requireID(appID))],
            requiresTeam: true,
            teamID: teamID
        )
    }

    // MARK: App groups

    public func listAppGroups(teamID: String) async throws -> [DeveloperAppGroup] {
        let response = try await transport.requestPlist(
            action: "ios/listApplicationGroups.action",
            requiresTeam: true,
            teamID: teamID
        )
        return try records(in: response, key: "applicationGroupList").compactMap(DeveloperAppGroup.init(record:))
    }

    public func addAppGroup(identifier: String, name: String, teamID: String) async throws -> DeveloperAppGroup {
        let response = try await transport.requestPlist(
            action: "ios/addApplicationGroup.action",
            parameters: [
                "identifier": .string(identifier),
                "name": .string(Self.appIDName(name))
            ],
            requiresTeam: true,
            teamID: teamID
        )
        guard let record = response.dictionary("applicationGroup"), let group = DeveloperAppGroup(record: record) else {
            throw DeveloperCoreError.malformedResponse("addApplicationGroup did not return a group")
        }
        return group
    }

    /// Assigns app groups to an App ID. The App ID needs the App Groups capability first (see `updateAppID`).
    public func assignAppGroups(_ groups: [DeveloperAppGroup], to appID: DeveloperAppID, teamID: String) async throws {
        _ = try await transport.requestPlist(
            action: "ios/assignApplicationGroupToAppId.action",
            parameters: [
                "appIdId": .string(try Self.requireID(appID)),
                "applicationGroups": .array(groups.map { .string($0.id) })
            ],
            requiresTeam: true,
            teamID: teamID
        )
    }

    // MARK: Helpers

    /// Apple accepts only letters, numbers and spaces in App ID and app group names.
    static func appIDName(_ name: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(.whitespaces)
        let cleaned = String(String.UnicodeScalarView(name.unicodeScalars.filter { allowed.contains($0) && $0.isASCII }))
            .trimmingCharacters(in: .whitespaces)
        return cleaned.isEmpty ? "App" : cleaned
    }

    private static func requireID(_ appID: DeveloperAppID) throws -> String {
        guard let id = appID.id, !id.isEmpty else {
            throw DeveloperCoreError.malformedResponse("App ID \(appID.bundleIdentifier) has no Apple appIdId")
        }
        return id
    }

    private func decodeAppID(in response: [String: PropertyListValue], action: String) throws -> DeveloperAppID {
        guard let record = response.dictionary("appId"),
              let identifier = record.string("identifier"),
              let name = record.string("name") else {
            throw DeveloperCoreError.malformedResponse("\(action) did not return an App ID")
        }
        return DeveloperAppID(record: record, identifier: identifier, name: name)
    }
}

extension DeveloperAppID {
    init(record: [String: PropertyListValue], identifier: String, name: String) {
        self.init(
            id: record.string("appIdId") ?? record.string("appId"),
            bundleIdentifier: identifier,
            name: name,
            features: record.dictionary("features") ?? [:]
        )
    }
}

extension RegisteredDevice {
    init?(record: [String: PropertyListValue]) {
        guard let udid = record.string("deviceNumber") else { return nil }
        self.init(udid: udid, name: record.string("name") ?? "", deviceID: record.string("deviceId"))
    }
}

extension DeveloperAppGroup {
    init?(record: [String: PropertyListValue]) {
        guard let id = record.string("applicationGroup"), let identifier = record.string("identifier") else {
            return nil
        }
        self.init(id: id, identifier: identifier, name: record.string("name") ?? "")
    }
}
