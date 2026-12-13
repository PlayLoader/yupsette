import Foundation

public enum AnisetteV3Error: Error, Sendable, Equatable {
    case invalidServer
    case httpStatus(Int)
    case responseTooLarge
    case invalidClientInfo
    case invalidProvisioningLookup
    case appleProvisioningFailed(String)
    case provisioningFailed(String)
    case unexpectedMessage(String)
    case headersFailed(String)
    case timedOut
}

/// Anisette from a SideStore v3 server (anisette-v3-server, omnisette-server).
///
/// The server provisions a separate ADI identity for this client instead of
/// handing out its own shared one. The identity is kept in `stateStore`, so it
/// survives relaunches and can move between v3 servers.
public actor RemoteAnisetteV3Provider: AnisetteProvider {
    public static let provisioningLookupURL = URL(string: "https://gsa.apple.com/grandslam/GsService2/lookup")!

    private struct ClientInfo: Sendable {
        let clientInfo: String
        let userAgent: String
    }

    private let server: URL
    private let stateStore: any AnisetteV3StateStore
    private let networking: any AnisetteV3Networking
    private let logHandler: AuthLogHandler?
    private let serial: String
    private let timeout: TimeInterval
    private let maximumResponseBytes = 1_048_576

    private var clientInfo: ClientInfo?
    private var state: AnisetteV3State?
    private var provisioning: Task<AnisetteV3State, Error>?

    public init(
        server: URL,
        stateStore: any AnisetteV3StateStore,
        networking: any AnisetteV3Networking = URLSessionAnisetteV3Networking(),
        logHandler: AuthLogHandler? = nil,
        serial: String = "0",
        timeout: TimeInterval = 30
    ) throws {
        guard server.scheme?.lowercased() == "https", server.host != nil else {
            throw AnisetteV3Error.invalidServer
        }
        self.server = server
        self.stateStore = stateStore
        self.networking = networking
        self.logHandler = logHandler
        self.serial = serial
        self.timeout = timeout
    }

    public func fetch(forceRefresh: Bool = false) async throws -> AnisetteHeaders {
        _ = forceRefresh
        logHandler?.record("Anisette v3: preparing client identity")
        let info = try await loadClientInfo()
        let current = try await provisionedState(info: info)
        do {
            let headers = try await headers(for: current, info: info)
            logHandler?.record("Anisette v3: authentication headers ready; values hidden")
            return headers
        } catch AnisetteV3Error.headersFailed(let message) where message.contains("-45061") {
            // The server no longer accepts this identity; provision a new one once.
            logHandler?.record("Anisette v3: server rejected the stored identity; reprovisioning")
            let fresh = try await provision(info: info, replacing: current)
            let headers = try await headers(for: fresh, info: info)
            logHandler?.record("Anisette v3: authentication headers ready; values hidden")
            return headers
        }
    }

    /// Forgets the provisioned identity. The next fetch provisions a new one.
    public func reset() async throws {
        provisioning?.cancel()
        provisioning = nil
        state = nil
        try await stateStore.clear()
    }

    // MARK: - State

    private func provisionedState(info: ClientInfo) async throws -> AnisetteV3State {
        if state == nil {
            if let stored = try await stateStore.load(), stored.identifier.count == 16 {
                state = stored
            } else {
                let generated = AnisetteV3State.generate()
                try await stateStore.save(generated)
                state = generated
            }
        }
        if let state, state.isProvisioned {
            return state
        }
        return try await provision(info: info, replacing: state)
    }

    private func provision(info: ClientInfo, replacing old: AnisetteV3State?) async throws -> AnisetteV3State {
        if let provisioning {
            logHandler?.record("Anisette v3: waiting for identity provisioning")
            return try await provisioning.value
        }
        logHandler?.record("Anisette v3: provisioning client identity")
        let identity = AnisetteV3State(identifier: old?.identifier ?? AnisetteV3State.generate().identifier)
        let task = Task { try await self.runProvisioning(identity, info: info) }
        provisioning = task
        defer { provisioning = nil }

        let provisioned = try await task.value
        try await stateStore.save(provisioned)
        state = provisioned
        logHandler?.record("Anisette v3: provisioned identity saved to state store")
        return provisioned
    }

    // MARK: - Server

    private func loadClientInfo() async throws -> ClientInfo {
        if let clientInfo { return clientInfo }
        var request = URLRequest(url: server.appendingPathComponent("v3/client_info"))
        request.timeoutInterval = timeout
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let object = try await json(for: request)
        guard let info = object["client_info"] as? String, !info.isEmpty,
              let agent = object["user_agent"] as? String, !agent.isEmpty else {
            throw AnisetteV3Error.invalidClientInfo
        }
        let loaded = ClientInfo(clientInfo: info, userAgent: agent)
        clientInfo = loaded
        logHandler?.record("Anisette v3: client information received")
        return loaded
    }

    private func headers(for state: AnisetteV3State, info: ClientInfo) async throws -> AnisetteHeaders {
        guard let adiPB = state.adiPB else { throw AnisetteV3Error.headersFailed("not provisioned") }
        var request = URLRequest(url: server.appendingPathComponent("v3/get_headers"))
        request.httpMethod = "POST"
        request.timeoutInterval = timeout
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = try JSONSerialization.data(withJSONObject: [
            "identifier": state.identifier.base64EncodedString(),
            "adi_pb": adiPB.base64EncodedString()
        ])

        let object = try await json(for: request)
        switch object["result"] as? String {
        case "Headers":
            guard let machineID = object["X-Apple-I-MD-M"] as? String, !machineID.isEmpty,
                  let otp = object["X-Apple-I-MD"] as? String, !otp.isEmpty else {
                throw AnisetteV3Error.headersFailed("missing X-Apple-I-MD or X-Apple-I-MD-M")
            }
            var values = Self.identityHeaders(for: state, info: info)
            values["X-Apple-I-MD-M"] = machineID
            values["X-Apple-I-MD"] = otp
            values["X-Apple-I-MD-RINFO"] = object["X-Apple-I-MD-RINFO"] as? String ?? "17106176"
            values["X-Apple-I-SRL-NO"] = serial
            logHandler?.record("Anisette v3: server returned required headers; values hidden")
            return AnisetteHeaders(values: values)
        case "GetHeadersError":
            throw AnisetteV3Error.headersFailed(object["message"] as? String ?? "unknown error")
        default:
            throw AnisetteV3Error.unexpectedMessage(object["result"] as? String ?? "missing result")
        }
    }

    private func socketURL() -> URL {
        var components = URLComponents(url: server.appendingPathComponent("v3/provisioning_session"), resolvingAgainstBaseURL: false)!
        components.scheme = "wss"
        return components.url!
    }

    // MARK: - Provisioning

    private func runProvisioning(_ identity: AnisetteV3State, info: ClientInfo) async throws -> AnisetteV3State {
        let lookup = try await applePlist(Self.provisioningLookupURL, method: "GET", body: nil, state: identity, info: info)
        guard let urls = lookup["urls"] as? [String: Any],
              let start = (urls["midStartProvisioning"] as? String).flatMap(URL.init(string:)),
              let finish = (urls["midFinishProvisioning"] as? String).flatMap(URL.init(string:)) else {
            throw AnisetteV3Error.invalidProvisioningLookup
        }

        let socket = networking.openSocket(socketURL())
        defer { socket.close() }

        for _ in 0..<8 {
            let message = try await receive(from: socket)
            switch message["result"] as? String {
            case "GiveIdentifier":
                try await send(["identifier": identity.identifier.base64EncodedString()], to: socket)

            case "GiveStartProvisioningData":
                let response = try await appleProvisioningResponse(start, request: [:], state: identity, info: info)
                guard let spim = response["spim"] as? String else {
                    throw AnisetteV3Error.appleProvisioningFailed("missing spim")
                }
                try await send(["spim": spim], to: socket)

            case "GiveEndProvisioningData":
                guard let cpim = message["cpim"] as? String else {
                    throw AnisetteV3Error.unexpectedMessage("GiveEndProvisioningData without cpim")
                }
                let response = try await appleProvisioningResponse(finish, request: ["cpim": cpim], state: identity, info: info)
                guard let ptm = response["ptm"] as? String, let tk = response["tk"] as? String else {
                    throw AnisetteV3Error.appleProvisioningFailed("missing ptm or tk")
                }
                try await send(["ptm": ptm, "tk": tk], to: socket)

            case "ProvisioningSuccess":
                guard let encoded = message["adi_pb"] as? String, let adiPB = Data(base64Encoded: encoded), !adiPB.isEmpty else {
                    throw AnisetteV3Error.unexpectedMessage("ProvisioningSuccess without adi_pb")
                }
                return AnisetteV3State(identifier: identity.identifier, adiPB: adiPB)

            case let result?:
                let detail = (message["message"] as? String).map { "\(result): \($0)" } ?? result
                throw AnisetteV3Error.provisioningFailed(detail)

            case nil:
                throw AnisetteV3Error.unexpectedMessage("missing result")
            }
        }
        throw AnisetteV3Error.unexpectedMessage("provisioning did not finish")
    }

    private func appleProvisioningResponse(
        _ url: URL,
        request: [String: String],
        state: AnisetteV3State,
        info: ClientInfo
    ) async throws -> [String: Any] {
        let body = try PropertyListSerialization.data(
            fromPropertyList: ["Header": [String: String](), "Request": request],
            format: .xml,
            options: 0
        )
        let plist = try await applePlist(url, method: "POST", body: body, state: state, info: info)
        guard let response = plist["Response"] as? [String: Any] else {
            throw AnisetteV3Error.appleProvisioningFailed("missing Response")
        }
        if let status = response["Status"] as? [String: Any],
           let code = (status["ec"] as? NSNumber)?.intValue, code != 0 {
            throw AnisetteV3Error.appleProvisioningFailed((status["em"] as? String).map { "\($0) (\(code))" } ?? "\(code)")
        }
        return response
    }

    private func applePlist(
        _ url: URL,
        method: String,
        body: Data?,
        state: AnisetteV3State,
        info: ClientInfo
    ) async throws -> [String: Any] {
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.httpBody = body
        request.timeoutInterval = timeout
        for (name, value) in Self.identityHeaders(for: state, info: info) where name != "X-Apple-I-SRL-NO" {
            request.setValue(value, forHTTPHeaderField: name)
        }
        request.setValue(info.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("text/x-xml-plist", forHTTPHeaderField: "Content-Type")
        request.setValue("*/*", forHTTPHeaderField: "Accept")

        let data = try await responseData(for: request)
        guard let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw AnisetteV3Error.appleProvisioningFailed("response is not a property list")
        }
        return plist
    }

    // MARK: - Helpers

    static func identityHeaders(for state: AnisetteV3State, info: String, now: Date = .now) -> [String: String] {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return [
            "X-Apple-I-Client-Time": formatter.string(from: now),
            "X-Apple-I-TimeZone": "UTC",
            "X-Apple-Locale": "en_US",
            "X-Apple-I-MD-LU": state.localUserID,
            "X-Mme-Device-Id": state.deviceID,
            "X-MMe-Client-Info": info
        ]
    }

    private static func identityHeaders(for state: AnisetteV3State, info: ClientInfo) -> [String: String] {
        identityHeaders(for: state, info: info.clientInfo)
    }

    private func json(for request: URLRequest) async throws -> [String: Any] {
        let data = try await responseData(for: request)
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw AnisetteV3Error.unexpectedMessage("response is not a JSON object")
        }
        return object
    }

    private func responseData(for request: URLRequest) async throws -> Data {
        let (data, response) = try await networking.data(for: request)
        if let response = response as? HTTPURLResponse, !(200..<300).contains(response.statusCode) {
            logHandler?.record("Anisette v3: HTTP \(response.statusCode)")
            throw AnisetteV3Error.httpStatus(response.statusCode)
        }
        if let response = response as? HTTPURLResponse {
            logHandler?.record("Anisette v3: HTTP \(response.statusCode), response bytes: \(data.count)")
        }
        guard data.count <= maximumResponseBytes else { throw AnisetteV3Error.responseTooLarge }
        return data
    }

    private func send(_ message: [String: String], to socket: any AnisetteV3Socket) async throws {
        let data = try JSONSerialization.data(withJSONObject: message)
        try await socket.send(String(decoding: data, as: UTF8.self))
    }

    private func receive(from socket: any AnisetteV3Socket) async throws -> [String: Any] {
        let timeout = self.timeout
        let text = try await withThrowingTaskGroup(of: String?.self) { group in
            group.addTask { try await socket.receive() }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
                return nil
            }
            defer { group.cancelAll() }
            guard let first = try await group.next(), let text = first else {
                socket.close()
                throw AnisetteV3Error.timedOut
            }
            return text
        }
        guard let object = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else {
            throw AnisetteV3Error.unexpectedMessage(String(text.prefix(200)))
        }
        return object
    }
}
