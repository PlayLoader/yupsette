/// No-op for previews; real sign-in uses `FortivaAppleAuthService`.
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
