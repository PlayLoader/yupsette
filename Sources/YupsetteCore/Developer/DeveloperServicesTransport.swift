import Foundation

/// Apple Developer Services plist transport. Mutations go out once; callers own retries.
public actor DeveloperServicesTransport {
    private let session: AppleSession
    private let anisetteProvider: any AnisetteProvider
    private let configuration: DeveloperAPIConfiguration
    private let urlSession: URLSession
    private let logHandler: AuthLogHandler?

    public init(
        session: AppleSession,
        anisetteProvider: any AnisetteProvider,
        configuration: DeveloperAPIConfiguration = .init(),
        urlSession: URLSession = .shared,
        logHandler: AuthLogHandler? = nil
    ) {
        self.session = session
        self.anisetteProvider = anisetteProvider
        self.configuration = configuration
        self.urlSession = urlSession
        self.logHandler = logHandler
    }

    public func requestPlist(
        action: String,
        parameters: [String: PropertyListValue] = [:],
        requiresTeam: Bool = false,
        teamID: String? = nil
    ) async throws -> [String: PropertyListValue] {
        logHandler?.record("Developer Services \(action): preparing plist request")
        var body: [String: PropertyListValue] = [
            "clientId": .string(configuration.clientID),
            "protocolVersion": .string(configuration.protocolVersion),
            "requestId": .string(UUID().uuidString.uppercased()),
            "userLocale": .array([.string("en_US")])
        ]

        if requiresTeam {
            guard let selectedTeamID = teamID ?? session.teamID, !selectedTeamID.isEmpty else {
                throw DeveloperCoreError.missingTeam
            }
            body["teamId"] = .string(selectedTeamID)
        }
        body.merge(parameters) { _, newValue in newValue }

        let endpoint = try makeEndpoint(action: action)
        logHandler?.record("Developer Services \(action): POST \(endpoint.absoluteString)")
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.httpBody = try PropertyListSerialization.data(
            fromPropertyList: body.mapValues(\.foundationObject),
            format: .xml,
            options: 0
        )

        let anisette = try await anisetteProvider.fetch(forceRefresh: false)
        logHandler?.record("Developer Services \(action): applying authenticated headers; values hidden")
        applyAuthenticationHeaders(to: &request, anisette: anisette)

        let (data, response) = try await urlSession.data(for: request)
        guard let httpResponse = response as? HTTPURLResponse else {
            logHandler?.record("Developer Services \(action): response was not HTTP")
            throw DeveloperCoreError.malformedResponse("Missing HTTP response")
        }
        let contentType = httpResponse.value(forHTTPHeaderField: "Content-Type") ?? "unknown"
        logHandler?.record(
            "Developer Services \(action): HTTP \(httpResponse.statusCode), Content-Type: \(contentType), response bytes: \(data.count)"
        )

        if httpResponse.statusCode == 401 || httpResponse.statusCode == 403 {
            logHandler?.record("Developer Services \(action): authentication rejected with HTTP \(httpResponse.statusCode)")
            throw DeveloperCoreError.sessionExpired("Developer Services returned HTTP \(httpResponse.statusCode). Sign in again.")
        }

        guard (200..<300).contains(httpResponse.statusCode) else {
            logHandler?.record("Developer Services \(action): rejected with HTTP \(httpResponse.statusCode)")
            throw DeveloperCoreError.requestFailed(
                status: httpResponse.statusCode,
                message: "Content-Type: \(contentType); response bytes: \(data.count)"
            )
        }

        let payload: [String: PropertyListValue]
        do {
            payload = try decodeDictionary(data)
        } catch {
            let prefix = data.prefix(16).map { String(format: "%02x", $0) }.joined(separator: " ")
            logHandler?.record(
                "Developer Services \(action): plist parse failed; first bytes hex: \(prefix.isEmpty ? "none" : prefix)"
            )
            throw DeveloperCoreError.malformedResponse(
                "Invalid plist response (HTTP \(httpResponse.statusCode), Content-Type: \(contentType), response bytes: \(data.count), first bytes: \(prefix.isEmpty ? "none" : prefix))"
            )
        }
        logHandler?.record("Developer Services \(action): plist keys [\(payload.keys.sorted().joined(separator: ", "))]")
        let resultCode = integer(payload["resultCode"] ?? payload["resultcode"])
        let userMessage = string(payload["userString"] ?? payload["resultString"]) ?? ""

        if SessionExpiredDetector.isExpired(
            httpStatus: httpResponse.statusCode,
            resultCode: resultCode,
            userMessage: userMessage
        ) {
            logHandler?.record("Developer Services \(action): session expired; resultCode \(resultCode.map { String($0) } ?? "none")")
            throw DeveloperCoreError.sessionExpired(userMessage)
        }

        if let resultCode, resultCode != 0 {
            logHandler?.record("Developer Services \(action): Apple returned resultCode \(resultCode)")
            let detail = userMessage.isEmpty ? "resultCode \(resultCode)" : "resultCode \(resultCode): \(userMessage)"
            throw DeveloperCoreError.requestFailed(status: httpResponse.statusCode, message: detail)
        }
        logHandler?.record("Developer Services \(action): request completed successfully")
        return payload
    }

    private func makeEndpoint(action: String) throws -> URL {
        let normalizedAction = action.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !normalizedAction.isEmpty,
              !normalizedAction.split(separator: "/").contains(".."),
              var components = URLComponents(
                url: configuration.plistBaseURL,
                resolvingAgainstBaseURL: false
              ) else {
            throw DeveloperCoreError.malformedResponse("Invalid Developer Services action")
        }
        let basePath = components.path.hasSuffix("/") ? String(components.path.dropLast()) : components.path
        components.path = "\(basePath)/\(normalizedAction)"
        components.queryItems = [URLQueryItem(name: "clientId", value: configuration.clientID)]
        guard let url = components.url else {
            throw DeveloperCoreError.malformedResponse("Could not form Developer Services URL")
        }
        return url
    }

    private func applyAuthenticationHeaders(to request: inout URLRequest, anisette: AnisetteHeaders) {
        request.setValue("text/x-xml-plist", forHTTPHeaderField: "Content-Type")
        request.setValue("text/x-xml-plist", forHTTPHeaderField: "Accept")
        request.setValue("Xcode", forHTTPHeaderField: "User-Agent")
        request.setValue("en-us", forHTTPHeaderField: "Accept-Language")
        request.setValue("com.apple.gs.xcode.auth", forHTTPHeaderField: "X-Apple-App-Info")
        request.setValue(configuration.xcodeVersion, forHTTPHeaderField: "X-Xcode-Version")
        request.setValue(session.dsid, forHTTPHeaderField: "X-Apple-I-Identity-Id")
        request.setValue(session.sessionToken, forHTTPHeaderField: "X-Apple-GS-Token")
        request.setValue("close", forHTTPHeaderField: "Connection")

        for (name, value) in anisette.values where name.caseInsensitiveCompare("X-MMe-Client-Info") != .orderedSame {
            request.setValue(value, forHTTPHeaderField: name)
        }

        let clientInfo = session.clientInfo ?? anisette["X-MMe-Client-Info"] ?? ""
        let macClientInfo = Self.macClientInfo(clientInfo)
        if !macClientInfo.isEmpty {
            request.setValue(macClientInfo, forHTTPHeaderField: "X-Mme-Client-Info")
        }
        if anisette["X-Apple-I-Locale"] == nil {
            request.setValue(anisette["X-Apple-Locale"] ?? "en_US", forHTTPHeaderField: "X-Apple-I-Locale")
        }
    }

    private func decodeDictionary(_ data: Data) throws -> [String: PropertyListValue] {
        do {
            let object = try PropertyListSerialization.propertyList(from: data, options: [], format: nil)
            guard let dictionary = object as? [String: Any] else {
                throw DeveloperCoreError.malformedResponse("Plist root is not a dictionary")
            }
            var result: [String: PropertyListValue] = [:]
            for (key, value) in dictionary {
                guard let converted = PropertyListValue(foundationObject: value) else {
                    throw DeveloperCoreError.malformedResponse("Unsupported plist value for \(key)")
                }
                result[key] = converted
            }
            return result
        } catch let error as DeveloperCoreError {
            throw error
        } catch {
            throw DeveloperCoreError.malformedResponse("Invalid plist response")
        }
    }

    private func integer(_ value: PropertyListValue?) -> Int? {
        guard case .integer(let number) = value else { return nil }
        return Int(exactly: number)
    }

    private func string(_ value: PropertyListValue?) -> String? {
        guard case .string(let text) = value else { return nil }
        return text
    }

    private static func macClientInfo(_ rawValue: String) -> String {
        let trimmed = rawValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.contains("<Mac") || trimmed.contains("Mac OS X;") {
            return trimmed.replacingOccurrences(of: "<macOS;", with: "<Mac OS X;")
        }
        return "<MacBookPro18,1> <Mac OS X;14.5;23F79> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
    }
}
