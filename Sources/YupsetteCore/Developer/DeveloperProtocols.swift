import Foundation

public protocol DeveloperService: Sendable {
    func listTeams(session: AppleSession) async throws -> [DeveloperTeam]
    func listAppIDs(teamID: String, session: AppleSession) async throws -> [DeveloperAppID]
    func createAppID(
        bundleIdentifier: String,
        name: String,
        teamID: String,
        session: AppleSession
    ) async throws -> DeveloperAppID
    func deleteAppID(id: String, teamID: String, session: AppleSession) async throws -> Bool
    func listDevices(teamID: String, session: AppleSession) async throws -> [RegisteredDevice]
    func ensureDevice(
        name: String,
        udid: String,
        teamID: String,
        session: AppleSession
    ) async throws -> RegisteredDevice
    func listDevelopmentCertificates(
        teamID: String,
        session: AppleSession
    ) async throws -> [DevelopmentCertificate]
    func revokeCertificate(id: String, teamID: String, session: AppleSession) async throws -> Bool
    func downloadProvisioningProfile(
        appID: DeveloperAppID,
        teamID: String,
        session: AppleSession
    ) async throws -> TeamProvisioningProfile
}

public protocol DeveloperSessionProviding: Sendable {
    func currentSession() async throws -> AppleSession
}
