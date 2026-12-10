import Foundation

public protocol AppleAuthService: Sendable {
    func signIn(_ credentials: AppleIDCredentials) async throws -> AuthFlowResult
    func completeTwoFactor(challengeID: String, code: String) async throws -> AppleSession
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

/// Implement with URLSession's normal TLS trust evaluation; never disable
/// certificate validation for Apple or Anisette requests.
public protocol GSARequesting: Sendable {
    func request(
        operation: String,
        parameters: [String: PropertyListValue]
    ) async throws -> [String: PropertyListValue]
}
