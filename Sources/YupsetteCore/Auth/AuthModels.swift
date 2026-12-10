import Foundation

/// Apple ID credentials are transient input. Do not persist or log this value.
public struct AppleIDCredentials: Sendable {
    public let appleID: String
    public let password: String

    public init(appleID: String, password: String) {
        self.appleID = appleID
        self.password = password
    }
}

/// Auth result returned by Fortiva's GSA/SRP flow.
public struct AuthResult: Sendable {
    public let userID: String
    public let authenticated: Bool
    public let dsid: String?
    public let sessionToken: String?
    public let needsTwoFactor: Bool

    public init(
        userID: String,
        authenticated: Bool,
        dsid: String? = nil,
        sessionToken: String? = nil,
        needsTwoFactor: Bool = false
    ) {
        self.userID = userID
        self.authenticated = authenticated
        self.dsid = dsid
        self.sessionToken = sessionToken
        self.needsTwoFactor = needsTwoFactor
    }
}

/// Sensitive Apple session material. Keep this in Keychain-backed storage;
/// never serialize it to a plain JSON file or include it in logs.
public struct AppleSession: Sendable, Codable {
    public let appleID: String
    public let dsid: String
    public let sessionToken: String
    public let userID: String
    public let deviceID: String
    public var teamID: String?
    public var teamName: String?
    public let createdAt: Date
    public let expiresAt: Date
    public var tokenIssuedAt: Date
    public var clientInfo: String?
    public var userAgent: String?
    public var anisetteHeaders: AnisetteHeaders?

    public init(
        appleID: String,
        dsid: String,
        sessionToken: String,
        userID: String,
        deviceID: String,
        teamID: String? = nil,
        teamName: String? = nil,
        createdAt: Date = .now,
        expiresAt: Date,
        tokenIssuedAt: Date = .now,
        clientInfo: String? = nil,
        userAgent: String? = nil,
        anisetteHeaders: AnisetteHeaders? = nil
    ) {
        self.appleID = appleID
        self.dsid = dsid
        self.sessionToken = sessionToken
        self.userID = userID
        self.deviceID = deviceID
        self.teamID = teamID
        self.teamName = teamName
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.tokenIssuedAt = tokenIssuedAt
        self.clientInfo = clientInfo
        self.userAgent = userAgent
        self.anisetteHeaders = anisetteHeaders
    }

    public var isExpired: Bool { Date.now >= expiresAt }
}

public struct AuthChallenge: Sendable, Equatable {
    public enum Method: Sendable, Equatable {
        case trustedDevice
        case sms
    }

    public let id: String
    public let method: Method
    public let maskedDestination: String?

    public init(id: String, method: Method, maskedDestination: String? = nil) {
        self.id = id
        self.method = method
        self.maskedDestination = maskedDestination
    }
}

public enum AuthFlowResult: Sendable, Equatable {
    case authenticated
    case challenge(AuthChallenge)
}

public enum AuthCoreError: Error, Sendable, Equatable {
    case invalidCredentials
    case invalidToken
    case sessionExpired(String)
    case anisetteUnavailable
    case malformedResponse(String)
    case challengeRejected
    case secureStorageFailure(Int32)
    case notImplemented
}
