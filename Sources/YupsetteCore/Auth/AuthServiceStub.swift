/// Explicit no-op implementation for previews and callers that only need the protocols.
/// Use `FortivaAppleAuthService` to run the concrete authentication flow.
public struct AppleAuthServiceStub: AppleAuthService {
    public init() {}

    public func signIn(_ credentials: AppleIDCredentials) async throws -> AuthFlowResult {
        throw AuthCoreError.notImplemented
    }

    public func completeTwoFactor(challengeID: String, code: String) async throws -> AppleSession {
        throw AuthCoreError.notImplemented
    }

    public func signOut() async throws {}
}
