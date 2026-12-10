import Foundation

public struct AnisetteHeaders: Sendable, Equatable, Codable {
    public let values: [String: String]

    public init(values: [String: String]) {
        self.values = values
    }

    public subscript(_ name: String) -> String? {
        values.first { $0.key.caseInsensitiveCompare(name) == .orderedSame }?.value
    }

    public static func metadata(userID: String, deviceID: String, now: Date = .now) -> [String: String] {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return [
            "X-Apple-I-Client-Time": formatter.string(from: now),
            "X-Apple-I-TimeZone": "UTC",
            "loc": "en_US",
            "X-Apple-Locale": "en_US",
            "X-Apple-I-MD-RINFO": "17106176",
            "X-Apple-I-MD-LU": Data(userID.utf8).base64EncodedString(),
            "X-Mme-Device-Id": deviceID,
            "X-Apple-I-SRL-NO": "0"
        ]
    }
}

public actor CachedAnisetteProvider: AnisetteProvider {
    private let provider: any AnisetteProvider
    private let ttl: TimeInterval
    private var cached: AnisetteHeaders?
    private var cachedAt: Date?

    public init(provider: any AnisetteProvider, ttl: TimeInterval = 300) {
        self.provider = provider
        self.ttl = ttl
    }

    public func fetch(forceRefresh: Bool = false) async throws -> AnisetteHeaders {
        if !forceRefresh,
           let cached,
           let cachedAt,
           Date.now.timeIntervalSince(cachedAt) < ttl {
            return cached
        }

        let fresh = try await provider.fetch(forceRefresh: forceRefresh)
        cached = fresh
        cachedAt = .now
        return fresh
    }
}
