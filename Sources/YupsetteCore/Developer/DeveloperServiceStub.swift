/// Placeholder for Fortiva-compatible Developer Services requests.
public struct DeveloperServiceStub: DeveloperService {
    public init() {}

    public func listTeams(session: AppleSession) async throws -> [DeveloperTeam] {
        throw DeveloperCoreError.notImplemented
    }

    public func listAppIDs(teamID: String, session: AppleSession) async throws -> [DeveloperAppID] {
        throw DeveloperCoreError.notImplemented
    }

    public func createAppID(
        bundleIdentifier: String,
        name: String,
        teamID: String,
        session: AppleSession
    ) async throws -> DeveloperAppID {
        throw DeveloperCoreError.notImplemented
    }

    public func deleteAppID(id: String, teamID: String, session: AppleSession) async throws -> Bool {
        throw DeveloperCoreError.notImplemented
    }

    public func listDevices(teamID: String, session: AppleSession) async throws -> [RegisteredDevice] {
        throw DeveloperCoreError.notImplemented
    }

    public func ensureDevice(
        name: String,
        udid: String,
        teamID: String,
        session: AppleSession
    ) async throws -> RegisteredDevice {
        throw DeveloperCoreError.notImplemented
    }

    public func listDevelopmentCertificates(
        teamID: String,
        session: AppleSession
    ) async throws -> [DevelopmentCertificate] {
        throw DeveloperCoreError.notImplemented
    }

    public func revokeCertificate(id: String, teamID: String, session: AppleSession) async throws -> Bool {
        throw DeveloperCoreError.notImplemented
    }

    public func downloadProvisioningProfile(
        appID: DeveloperAppID,
        teamID: String,
        session: AppleSession
    ) async throws -> TeamProvisioningProfile {
        throw DeveloperCoreError.notImplemented
    }
}

public enum DeveloperCoreError: Error, Sendable, Equatable {
    case notImplemented
    case missingTeam
    case sessionExpired(String)
    case malformedResponse(String)
    case requestFailed(status: Int, message: String)
}
