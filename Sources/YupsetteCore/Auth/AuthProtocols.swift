import Foundation

public protocol AppleAuthService: Sendable {
    func signIn(_ credentials: AppleIDCredentials) async throws -> AuthFlowResult
    func completeTwoFactor(challengeID: String, code: String) async throws -> AppleSession
    func switchTwoFactorToSMS(challengeID: String) async throws -> AuthChallenge
    func resendTwoFactorCode(challengeID: String) async throws
    func signOut() async throws
}

public protocol AppleSessionStore: Sendable {
    func load() async throws -> AppleSession?
    func save(_ session: AppleSession) async throws
    func clear() async throws
}

public protocol AnisetteProvider: Sendable {
    func fetch(forceRefresh: Bool) async throws -> AnisetteHeaders
}

/// Use URLSession's normal certificate checks for Apple and Anisette calls.
public protocol GSARequesting: Sendable {
    func request(
        operation: String,
        parameters: [String: PropertyListValue]
    ) async throws -> [String: PropertyListValue]
}
