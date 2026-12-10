import Foundation
import Security

/// Stores the Apple session as a binary property list in the system Keychain.
/// The session token is never written to a file or logged.
public actor KeychainAppleSessionStore: AppleSessionStore {
    private let service: String
    private let account: String

    public init(
        service: String = Bundle.main.bundleIdentifier ?? "YupsetteCore",
        account: String = "apple-session"
    ) {
        self.service = service
        self.account = account
    }

    public func load() async throws -> AppleSession? {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw AuthCoreError.secureStorageFailure(status)
        }

        do {
            return try PropertyListDecoder().decode(AppleSession.self, from: data)
        } catch {
            // Do not silently delete unreadable credentials; surface the issue
            // so the caller can decide whether to reauthenticate.
            throw AuthCoreError.malformedResponse("Stored Apple session could not be decoded")
        }
    }

    public func save(_ session: AppleSession) async throws {
        let data: Data
        do {
            let encoder = PropertyListEncoder()
            encoder.outputFormat = .binary
            data = try encoder.encode(session)
        } catch {
            throw AuthCoreError.malformedResponse("Apple session could not be encoded")
        }

        let query = baseQuery
        let attributes: [String: Any] = [kSecValueData as String: data]
        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess { return }
        guard updateStatus == errSecItemNotFound else {
            throw AuthCoreError.secureStorageFailure(updateStatus)
        }

        var insert = query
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
