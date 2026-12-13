import Foundation

/// Not wired yet; the Developer Services calls are still TODO.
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

public enum DeveloperCoreError: Error, LocalizedError, Sendable, Equatable {
    case notImplemented
    case missingTeam
    case sessionExpired(String)
    case malformedResponse(String)
    case requestFailed(status: Int, message: String)

    public var errorDescription: String? {
        switch self {
        case .notImplemented:
            return "This Developer Services operation is not implemented."
        case .missingTeam:
            return "Developer Services needs a selected Team ID."
        case .sessionExpired(let message):
            return message.isEmpty ? "The Apple Developer Services session expired. Sign in again." : message
        case .malformedResponse(let message):
            return "Apple Developer Services returned an unexpected response: \(message)"
        case .requestFailed(let status, let message):
            return message.isEmpty
                ? "Apple Developer Services request failed (HTTP \(status))."
                : "Apple Developer Services request failed (HTTP \(status)): \(message)"
        }
    }
}
