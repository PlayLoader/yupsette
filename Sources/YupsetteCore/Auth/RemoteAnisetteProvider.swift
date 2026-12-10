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

/// Fetches anisette values from an app-configured remote JSON endpoint.
/// Expected response shape is a flat JSON object whose values are strings,
/// including `X-Apple-I-MD-M`. URLSession keeps its normal TLS validation.
public actor RemoteAnisetteProvider: AnisetteProvider {
    private let endpoint: URL
    private let requestHeaders: [String: String]
    private let urlSession: URLSession
    private let maximumResponseBytes: Int

    public init(
        endpoint: URL,
        requestHeaders: [String: String] = [:],
        urlSession: URLSession = .shared,
        allowsInsecureHTTP: Bool = false,
        maximumResponseBytes: Int = 1_048_576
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
    }

    public func fetch(forceRefresh: Bool = false) async throws -> AnisetteHeaders {
        // This provider does not cache; every invocation fetches fresh data.
        _ = forceRefresh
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
        return AnisetteHeaders(values: values)
    }
}

/// Small app-facing API for fetching anisette headers through a configured
/// provider. Apps can inject their own provider or use a remote JSON endpoint.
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
