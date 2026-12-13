import CryptoKit
import Foundation
import Security

/// The identity an anisette v3 server provisions for this client.
/// `adiPB` is the provisioned ADI data; keep it with the identifier.
public struct AnisetteV3State: Sendable, Codable, Equatable {
    public let identifier: Data
    public var adiPB: Data?

    public init(identifier: Data, adiPB: Data? = nil) {
        self.identifier = identifier
        self.adiPB = adiPB
    }

    public static func generate() -> AnisetteV3State {
        var generator = SystemRandomNumberGenerator()
        return AnisetteV3State(identifier: Data((0..<16).map { _ in UInt8.random(in: .min ... .max, using: &generator) }))
    }

    public var isProvisioned: Bool {
        adiPB?.isEmpty == false
    }

    public var deviceID: String {
        var bytes = [UInt8](repeating: 0, count: 16)
        identifier.prefix(16).enumerated().forEach { bytes[$0.offset] = $0.element }
        return UUID(uuid: (
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
        )).uuidString
    }

    public var localUserID: String {
        SHA256.hash(data: identifier).map { String(format: "%02x", $0) }.joined()
    }
}

public protocol AnisetteV3StateStore: Sendable {
    func load() async throws -> AnisetteV3State?
    func save(_ state: AnisetteV3State) async throws
    func clear() async throws
}

public actor InMemoryAnisetteV3StateStore: AnisetteV3StateStore {
    private var state: AnisetteV3State?

    public init(state: AnisetteV3State? = nil) {
        self.state = state
    }

    public func load() async throws -> AnisetteV3State? { state }
    public func save(_ state: AnisetteV3State) async throws { self.state = state }
    public func clear() async throws { state = nil }
}

/// Device-only Keychain storage for the provisioned anisette identity.
public actor KeychainAnisetteV3StateStore: AnisetteV3StateStore {
    private let service: String
    private let account: String

    public init(
        service: String = Bundle.main.bundleIdentifier ?? "YupsetteCore",
        account: String = "anisette-v3-state"
    ) {
        self.service = service
        self.account = account
    }

    public func load() async throws -> AnisetteV3State? {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw AuthCoreError.secureStorageFailure(status)
        }
        guard let state = try? PropertyListDecoder().decode(AnisetteV3State.self, from: data) else {
            throw AuthCoreError.malformedResponse("Stored anisette state could not be decoded")
        }
        return state
    }

    public func save(_ state: AnisetteV3State) async throws {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        guard let data = try? encoder.encode(state) else {
            throw AuthCoreError.malformedResponse("Anisette state could not be encoded")
        }

        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if updateStatus == errSecSuccess { return }
        guard updateStatus == errSecItemNotFound else {
            throw AuthCoreError.secureStorageFailure(updateStatus)
        }

        var insert = baseQuery
        insert[kSecValueData as String] = data
        insert[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(insert as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw AuthCoreError.secureStorageFailure(addStatus)
        }
    }

    public func clear() async throws {
        let status = SecItemDelete(baseQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw AuthCoreError.secureStorageFailure(status)
        }
    }

    private var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
    }
}
