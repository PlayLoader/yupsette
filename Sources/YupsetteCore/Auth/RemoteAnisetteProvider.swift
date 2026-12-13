import Foundation

public enum RemoteAnisetteError: Error, Sendable, Equatable {
    case invalidEndpoint
    case invalidRequestHeader
    case nonHTTPResponse
    case httpStatus(Int)
    case responseTooLarge
    case invalidJSON
    case missingRequiredHeader(String)
}

/// Fetches anisette headers from a remote JSON endpoint. Values must be strings;
/// URLSession keeps its normal TLS checks.
public actor RemoteAnisetteProvider: AnisetteProvider {
    private let endpoint: URL
    private let requestHeaders: [String: String]
    private let urlSession: URLSession
    private let maximumResponseBytes: Int
    private let logHandler: AuthLogHandler?

    public init(
        endpoint: URL,
        requestHeaders: [String: String] = [:],
        urlSession: URLSession = .shared,
        allowsInsecureHTTP: Bool = false,
        maximumResponseBytes: Int = 1_048_576,
        logHandler: AuthLogHandler? = nil
    ) throws {
        guard let scheme = endpoint.scheme?.lowercased(),
              (scheme == "https" || (scheme == "http" && allowsInsecureHTTP)),
              endpoint.host != nil,
              maximumResponseBytes > 0 else {
            throw RemoteAnisetteError.invalidEndpoint
        }
        guard requestHeaders.allSatisfy({ entry in
            !entry.key.isEmpty && !entry.key.contains(where: { $0.isWhitespace || $0.isNewline || $0 == ":" }) &&
            !entry.value.contains("\r") && !entry.value.contains("\n")
        }) else {
            throw RemoteAnisetteError.invalidRequestHeader
        }

        self.endpoint = endpoint
        self.requestHeaders = requestHeaders
        self.urlSession = urlSession
        self.maximumResponseBytes = maximumResponseBytes
        self.logHandler = logHandler
    }

    public func fetch(forceRefresh: Bool = false) async throws -> AnisetteHeaders {
        // No cache here; every call fetches fresh headers.
        _ = forceRefresh
        logHandler?.record("Anisette: requesting fresh headers")
        var request = URLRequest(url: endpoint)
        request.httpMethod = "GET"
        request.timeoutInterval = 15
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        for (name, value) in requestHeaders {
            request.setValue(value, forHTTPHeaderField: name)
        }

        let (bytes, response) = try await urlSession.bytes(for: request)
        guard let response = response as? HTTPURLResponse else {
            throw RemoteAnisetteError.nonHTTPResponse
        }
        logHandler?.record("Anisette: HTTP \(response.statusCode)")
        guard (200..<300).contains(response.statusCode) else {
            throw RemoteAnisetteError.httpStatus(response.statusCode)
        }
        var data = Data()
        for try await byte in bytes {
            guard data.count < maximumResponseBytes else {
                throw RemoteAnisetteError.responseTooLarge
            }
            data.append(byte)
        }
        guard let object = try? JSONSerialization.jsonObject(with: data),
              let dictionary = object as? [String: Any] else {
            throw RemoteAnisetteError.invalidJSON
        }

        var values: [String: String] = [:]
        for (key, value) in dictionary {
            if let value = value as? String, !value.isEmpty {
                values[key] = value
            }
        }
        guard values.contains(where: {
            $0.key.caseInsensitiveCompare("X-Apple-I-MD-M") == .orderedSame
        }) else {
            throw RemoteAnisetteError.missingRequiredHeader("X-Apple-I-MD-M")
        }
        logHandler?.record("Anisette: received \(values.count) header values; values hidden")
        return AnisetteHeaders(values: values)
    }
}

/// App-facing wrapper for a configured anisette provider.
public actor AnisetteBridge {
    private var provider: any AnisetteProvider

    public init(provider: any AnisetteProvider) {
        self.provider = provider
    }

    public init(
        endpoint: URL,
        requestHeaders: [String: String] = [:],
        urlSession: URLSession = .shared
    ) throws {
        provider = try RemoteAnisetteProvider(
            endpoint: endpoint,
            requestHeaders: requestHeaders,
            urlSession: urlSession
        )
    }

    public func useRemote(
        endpoint: URL,
        requestHeaders: [String: String] = [:],
        urlSession: URLSession = .shared
    ) throws {
        provider = try RemoteAnisetteProvider(
            endpoint: endpoint,
            requestHeaders: requestHeaders,
            urlSession: urlSession
        )
    }

    public func use(provider: any AnisetteProvider) {
        self.provider = provider
    }

    public func fetchHeaders(forceRefresh: Bool = false) async throws -> AnisetteHeaders {
        try await provider.fetch(forceRefresh: forceRefresh)
    }
}
