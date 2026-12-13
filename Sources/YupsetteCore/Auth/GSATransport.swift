import Foundation
import os

public enum GSATransportError: Error, Sendable, Equatable {
    case invalidOperation
    case invalidEndpoint
    case invalidHeader
    case nonHTTPResponse
    case httpStatus(Int)
    case rateLimited
    case serverError(Int)
    case responseTooLarge
    case malformedPropertyList(
        operation: String,
        httpStatus: Int,
        contentType: String?,
        responseBytes: Int,
        prefixHex: String,
        formatHint: String
    )
    case unexpectedResponse(httpStatus: Int, contentType: String?, rootKeys: [String])
}

public struct GSAConfiguration: Sendable {
    public let endpoint: URL
    public let clientInfo: String?
    public let userAgent: String?
    public let xcodeVersion: String
    public let maximumResponseBytes: Int

    public init(
        endpoint: URL = AuthEndpoints.grandSlam,
        clientInfo: String? = nil,
        userAgent: String? = nil,
        xcodeVersion: String = "27.0 (27A5218g)",
        maximumResponseBytes: Int = 2_097_152
    ) {
        self.endpoint = endpoint
        self.clientInfo = clientInfo
        self.userAgent = userAgent
        self.xcodeVersion = xcodeVersion
        self.maximumResponseBytes = maximumResponseBytes
    }
}

/// Sends GSA plist requests once. Callers decide whether a request is safe to retry.
public actor GSATransport: GSARequesting {
    private static let logger = Logger(subsystem: "com.playloader.yupsette", category: "GSATransport")

    private let anisetteProvider: any AnisetteProvider
    private let userID: String
    private var deviceID: String
    private let configuration: GSAConfiguration
    private let urlSession: URLSession
    private let logHandler: AuthLogHandler?

    public init(
        anisetteProvider: any AnisetteProvider,
        userID: String,
        deviceID: String,
        configuration: GSAConfiguration = .init(),
        urlSession: URLSession = .shared,
        logHandler: AuthLogHandler? = nil
    ) {
        self.anisetteProvider = anisetteProvider
        self.userID = userID
        self.deviceID = deviceID
        self.configuration = configuration
        self.urlSession = urlSession
        self.logHandler = logHandler
    }

    public func request(
        operation: String,
        parameters: [String: PropertyListValue]
    ) async throws -> [String: PropertyListValue] {
        let operation = operation.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !operation.isEmpty else { throw GSATransportError.invalidOperation }
        guard configuration.endpoint.scheme?.lowercased() == "https",
              configuration.endpoint.host != nil,
              configuration.maximumResponseBytes > 0 else {
            throw GSATransportError.invalidEndpoint
        }

        logHandler?.record("GSA \(operation): preparing request")
        let anisette = try await anisetteProvider.fetch(forceRefresh: false)
        if let anisetteDeviceID = anisette["X-Mme-Device-Id"], !anisetteDeviceID.isEmpty {
            deviceID = anisetteDeviceID
        }
        let configuredClientInfo = configuration.clientInfo ?? anisette["X-MMe-Client-Info"]
        let resolvedClientInfo = Self.fixClientInfo(configuredClientInfo)
        let effectiveClientInfo = operation == "apptokens"
            ? Self.macClientInfo(resolvedClientInfo)
            : resolvedClientInfo
        let effectiveUserAgent = operation == "apptokens"
            ? Self.userAgent(for: effectiveClientInfo)
            : (configuration.userAgent ?? Self.userAgent(for: effectiveClientInfo))
        guard [effectiveClientInfo, effectiveUserAgent, configuration.xcodeVersion].allSatisfy({
            !$0.contains("\r") && !$0.contains("\n")
        }) else {
            throw GSATransportError.invalidHeader
        }

        var requestParameters = parameters
        requestParameters["o"] = .string(operation)
        requestParameters["cpd"] = .dictionary(makeCPD(from: anisette, clientInfo: effectiveClientInfo))

        let requestRoot: [String: PropertyListValue] = [
            "Header": .dictionary(["Version": .string("1.0.1")]),
            "Request": .dictionary(requestParameters)
        ]
        let body = try PropertyListSerialization.data(
            fromPropertyList: requestRoot.mapValues(\.foundationObject),
            format: .xml,
            options: 0
        )

        var urlRequest = URLRequest(url: configuration.endpoint)
        urlRequest.httpMethod = "POST"
        urlRequest.timeoutInterval = 30
        urlRequest.httpBody = body
        urlRequest.setValue("text/xml", forHTTPHeaderField: "Content-Type")
        urlRequest.setValue("text/x-xml-plist", forHTTPHeaderField: "Accept")
        urlRequest.setValue(effectiveUserAgent, forHTTPHeaderField: "User-Agent")
        urlRequest.setValue(effectiveClientInfo, forHTTPHeaderField: "X-Mme-Client-Info")
        urlRequest.setValue("close", forHTTPHeaderField: "Connection")
        if let mdm = anisette["X-Apple-I-MD-M"] {
            urlRequest.setValue(mdm, forHTTPHeaderField: "X-Apple-I-MD-M")
        }
        if !deviceID.isEmpty {
            urlRequest.setValue(deviceID, forHTTPHeaderField: "X-Mme-Device-Id")
        }
        if operation == "apptokens" {
            urlRequest.setValue("com.apple.gs.xcode.auth", forHTTPHeaderField: "X-Apple-App-Info")
            urlRequest.setValue(configuration.xcodeVersion, forHTTPHeaderField: "X-Xcode-Version")
        }
        let (bytes, response) = try await urlSession.bytes(for: urlRequest)
        guard let httpResponse = response as? HTTPURLResponse else {
            throw GSATransportError.nonHTTPResponse
        }
        Self.logger.info("GSA \(operation, privacy: .public) HTTP status=\(httpResponse.statusCode), content-type=\(httpResponse.value(forHTTPHeaderField: "Content-Type") ?? "unknown", privacy: .public)")
        logHandler?.record("GSA \(operation): HTTP \(httpResponse.statusCode), response started")
        if httpResponse.statusCode == 429 { throw GSATransportError.rateLimited }
        if (500..<600).contains(httpResponse.statusCode) {
            throw GSATransportError.serverError(httpResponse.statusCode)
        }

        var responseData = Data()
        for try await byte in bytes {
            guard responseData.count < configuration.maximumResponseBytes else {
                throw GSATransportError.responseTooLarge
            }
            responseData.append(byte)
        }
        logHandler?.record("GSA \(operation): received \(responseData.count) response bytes")
        let plistData = Self.addPlistWrapperIfNeeded(responseData)
        let rootObject: Any
        do {
            rootObject = try PropertyListSerialization.propertyList(
                from: plistData,
                options: [],
                format: nil
            )
        } catch {
            Self.logger.error("GSA \(operation, privacy: .public) response was not a valid plist; bytes=\(responseData.count)")
            logHandler?.record("GSA \(operation): \(responseData.count) bytes; plist parsing failed")
            if !(200..<300).contains(httpResponse.statusCode) {
                throw GSATransportError.httpStatus(httpResponse.statusCode)
            }
            throw GSATransportError.malformedPropertyList(
                operation: operation,
                httpStatus: httpResponse.statusCode,
                contentType: httpResponse.value(forHTTPHeaderField: "Content-Type"),
                responseBytes: responseData.count,
                prefixHex: responseData.prefix(16).map { String(format: "%02x", $0) }.joined(separator: " "),
                formatHint: Self.responseFormatHint(responseData)
            )
        }
        guard let root = rootObject as? [String: Any] else {
            Self.logger.error("GSA \(operation, privacy: .public) plist root is not a dictionary")
            throw GSATransportError.unexpectedResponse(
                httpStatus: httpResponse.statusCode,
                contentType: httpResponse.value(forHTTPHeaderField: "Content-Type"),
                rootKeys: ["<non-dictionary plist root>"]
            )
        }
        let rootKeys = root.keys.sorted().joined(separator: ",")
        guard let responseDictionary = root["Response"] as? [String: Any]
                ?? ((root["Status"] != nil || root["ec"] != nil) ? root : nil) else {
            Self.logger.error("GSA \(operation, privacy: .public) plist has no Response dictionary; root keys=\(rootKeys, privacy: .public)")
            throw GSATransportError.unexpectedResponse(
                httpStatus: httpResponse.statusCode,
                contentType: httpResponse.value(forHTTPHeaderField: "Content-Type"),
                rootKeys: Array(root.keys).sorted()
            )
        }

        var result: [String: PropertyListValue] = [:]
        for (key, value) in responseDictionary {
            guard let converted = PropertyListValue(foundationObject: value) else {
                throw GSATransportError.malformedPropertyList(
                    operation: operation,
                    httpStatus: httpResponse.statusCode,
                    contentType: httpResponse.value(forHTTPHeaderField: "Content-Type"),
                    responseBytes: responseData.count,
                    prefixHex: responseData.prefix(16).map { String(format: "%02x", $0) }.joined(separator: " "),
                    formatHint: "plist contains unsupported value at key \(key)"
                )
            }
            result[key] = converted
        }
        logHandler?.record("GSA \(operation): parsed response keys [\(result.keys.sorted().joined(separator: ", "))]")
        return result
    }

    private func makeCPD(
        from anisette: AnisetteHeaders,
        clientInfo: String
    ) -> [String: PropertyListValue] {
        let locale = anisette["X-Apple-Locale"] ?? "en_US"
        let clientTime = anisette["X-Apple-I-Client-Time"] ?? Self.currentClientTime()
        let fallbackLU = Data(userID.utf8).base64EncodedString()
        let lu = anisette["X-Apple-I-MD-LU"] ?? fallbackLU
        let rinfo = Int64(anisette["X-Apple-I-MD-RINFO"] ?? "") ?? 17_106_176

        return [
            "bootstrap": .boolean(true),
            "icscrec": .boolean(true),
            "pbe": .boolean(false),
            "prkgen": .boolean(true),
            "svct": .string("iCloud"),
            "loc": .string(locale),
            "X-Apple-Locale": .string(locale),
            "X-Apple-I-MD": .string(anisette["X-Apple-I-MD"] ?? ""),
            "X-Apple-I-MD-M": .string(anisette["X-Apple-I-MD-M"] ?? ""),
            "X-Mme-Device-Id": .string(deviceID),
            "X-Apple-I-MD-LU": .string(lu),
            "X-Apple-I-MD-RINFO": .integer(rinfo),
            "X-Apple-I-SRL-NO": .string(anisette["X-Apple-I-SRL-NO"] ?? "0"),
            "X-Apple-I-Client-Time": .string(clientTime),
            "X-Apple-I-TimeZone": .string(anisette["X-Apple-I-TimeZone"] ?? "UTC"),
            "X-MMe-Client-Info": .string(clientInfo)
        ]
    }

    private static func fixClientInfo(_ value: String?) -> String {
        let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let selected = trimmed.isEmpty
            ? "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>"
            : trimmed
        return selected.replacingOccurrences(of: "com.apple.dt.Xcode", with: "com.apple.akd")
    }

    private static func macClientInfo(_ value: String) -> String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.contains("<Mac") || trimmed.contains("Mac OS X;") {
            return trimmed.replacingOccurrences(of: "<macOS;", with: "<Mac OS X;")
        }
        return "<MacBookPro18,1> <Mac OS X;14.5;23F79> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
    }

    private static func userAgent(for clientInfo: String) -> String {
        let lowered = clientInfo.lowercased()
        if clientInfo.contains("14.") || lowered.contains("darwin/23") {
            return "akd/1.0 CFNetwork/1496.0.7 Darwin/23.5.0"
        }
        if clientInfo.contains("15.") || lowered.contains("darwin/24") {
            return "akd/1.0 CFNetwork/1568.100.1 Darwin/24.0.0"
        }
        if clientInfo.contains("13.") || lowered.contains("darwin/22") {
            return "akd/1.0 CFNetwork/1410.0.3 Darwin/22.6.0"
        }
        return "akd/1.0 CFNetwork/808.1.4"
    }

    private static func currentClientTime() -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: .now)
    }

    private static func addPlistWrapperIfNeeded(_ data: Data) -> Data {
        let whitespace = CharacterSet(charactersIn: " \t\r\n")
        let text = String(decoding: data, as: UTF8.self)
        let trimmed = text.trimmingCharacters(in: whitespace)
        if trimmed.hasPrefix("<?xml") || data.starts(with: Array("bplist".utf8)) {
            return data
        }
        var wrapped = Data("<?xml version='1.0' encoding='UTF-8'?>\n<!DOCTYPE plist PUBLIC '-//Apple//DTD PLIST 1.0//EN' 'http://www.apple.com/DTDs/PropertyList-1.0.dtd'>\n<plist version='1.0'>\n".utf8)
        wrapped.append(data)
        wrapped.append(Data("\n</plist>".utf8))
        return wrapped
    }

    private static func responseFormatHint(_ data: Data) -> String {
        if data.starts(with: Array("bplist".utf8)) { return "binary plist" }
        let prefix = String(decoding: data.prefix(256), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        if prefix.hasPrefix("<?xml") || prefix.hasPrefix("<plist") { return "XML plist" }
        if prefix.hasPrefix("<!doctype html") || prefix.hasPrefix("<html") { return "HTML" }
        if prefix.hasPrefix("{") || prefix.hasPrefix("[") { return "JSON-like text" }
        if prefix.isEmpty { return "empty response" }
        return "unknown/text or binary"
    }
}
