import Foundation

/// The `com.apple.gs.xcode.auth` token used for Developer Services, and when Apple says it expires.
public struct XcodeAppToken: Sendable, Equatable {
    public static let app = "com.apple.gs.xcode.auth"

    public let token: String
    public let expiresAt: Date?

    public init(token: String, expiresAt: Date?) {
        self.token = token
        self.expiresAt = expiresAt
    }

    /// Apple sends `expiry` in milliseconds since 1970; accept seconds too.
    static func date(fromExpiry value: Int64) -> Date? {
        guard value > 0 else { return nil }
        let seconds = value > 100_000_000_000 ? Double(value) / 1000 : Double(value)
        return Date(timeIntervalSince1970: seconds)
    }

    static func expiry(from value: Any?) -> Date? {
        switch value {
        case let number as NSNumber: return date(fromExpiry: number.int64Value)
        case let string as String: return Int64(string).flatMap(date(fromExpiry:))
        default: return nil
        }
    }
}
