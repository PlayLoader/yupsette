import Foundation

/// Team and App ID operations used by the login demo's developer panel.
public actor DeveloperServicesClient {
    private let transport: DeveloperServicesTransport

    public init(
        session: AppleSession,
        anisetteProvider: any AnisetteProvider,
        configuration: DeveloperAPIConfiguration = .init(),
        urlSession: URLSession = .shared,
        logHandler: AuthLogHandler? = nil
    ) {
        transport = DeveloperServicesTransport(
            session: session,
            anisetteProvider: anisetteProvider,
            configuration: configuration,
            urlSession: urlSession,
            logHandler: logHandler
        )
    }

    public func listTeams() async throws -> [DeveloperTeam] {
        let response = try await transport.requestPlist(action: "listTeams.action")
        return try records(in: response, key: "teams").compactMap { item in
            guard let id = item.string("teamId"), let name = item.string("name") else { return nil }
            return DeveloperTeam(id: id, name: name, type: item.string("type"))
        }
    }

    public func listAppIDs(teamID: String) async throws -> [DeveloperAppID] {
        let pageSize = 500
        var page = 1
        var appIDs: [DeveloperAppID] = []
        while true {
            let response = try await transport.requestPlist(
                action: "ios/listAppIds.action",
                parameters: [
                    "pageNumber": .integer(Int64(page)),
                    "pageSize": .integer(Int64(pageSize)),
                    "sort": .string("name=asc")
                ],
                requiresTeam: true,
                teamID: teamID
            )
            let records = try records(in: response, key: "appIds")
            appIDs += records.compactMap { item in
                guard let identifier = item.string("identifier"), let name = item.string("name") else { return nil }
                return DeveloperAppID(
                    id: item.string("appIdId") ?? item.string("appId"),
                    bundleIdentifier: identifier,
                    name: name
                )
            }
            guard records.count == pageSize else { break }
            page += 1
        }
        return appIDs
    }

    private func records(
        in response: [String: PropertyListValue],
        key: String
    ) throws -> [[String: PropertyListValue]] {
        guard case .array(let values)? = response[key] else {
            let responseKeys = response.keys.sorted().joined(separator: ", ")
            throw DeveloperCoreError.malformedResponse(
                "expected \(key); received keys: \(responseKeys.isEmpty ? "none" : responseKeys)"
            )
        }
        return values.compactMap { value in
            guard case .dictionary(let record) = value else { return nil }
            return record
        }
    }
}

private extension Dictionary where Key == String, Value == PropertyListValue {
    func string(_ key: String) -> String? {
        guard case .string(let value) = self[key] else { return nil }
        return value
    }
}
