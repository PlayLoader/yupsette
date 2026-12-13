import Foundation

public struct TrustedPhoneNumber: Sendable, Equatable {
    public let id: Int64
    public let maskedNumber: String?

    public init(id: Int64, maskedNumber: String? = nil) {
        self.id = id
        self.maskedNumber = maskedNumber
    }
}

public enum TwoFactorTransportError: Error, Sendable, Equatable {
    case invalidConfiguration
    case nonHTTPResponse
    case httpStatus(Int)
    case malformedResponse
    case noTrustedPhone
    case rejectedCode(Int64?)
}

/// GSA trusted-device and SMS calls.
public actor TwoFactorTransport {
    private let anisetteProvider: any AnisetteProvider
    private let urlSession: URLSession
    private let clientInfo: String?
    private let userAgent: String?
    private let xcodeVersion: String
    private let logHandler: AuthLogHandler?

    public init(
        anisetteProvider: any AnisetteProvider,
        clientInfo: String? = nil,
        userAgent: String? = nil,
        xcodeVersion: String = "27.0 (27A5218g)",
        urlSession: URLSession = .shared,
        logHandler: AuthLogHandler? = nil
    ) {
        self.anisetteProvider = anisetteProvider
        self.clientInfo = clientInfo
        self.userAgent = userAgent
        self.xcodeVersion = xcodeVersion
        self.urlSession = urlSession
        self.logHandler = logHandler
    }

    @discardableResult
    public func sendTrustedDeviceCode(
        dsid: String,
        idmsToken: String,
        userID: String,
        deviceID: String
    ) async throws -> Int {
        let (_, response) = try await perform(
            url: AuthEndpoints.trustedDeviceVerification,
            method: "GET",
            dsid: dsid,
            idmsToken: idmsToken,
            userID: userID,
            deviceID: deviceID
        )
        guard response.statusCode == 200 || response.statusCode == 412 else {
            throw TwoFactorTransportError.httpStatus(response.statusCode)
        }
        return response.statusCode
    }

    public func verifyTrustedDeviceCode(
        _ code: String,
        dsid: String,
        idmsToken: String,
        userID: String,
        deviceID: String
    ) async throws {
        let extra = ["security-code": code]
        let (data, response) = try await perform(
            url: AuthEndpoints.grandSlamValidate,
            method: "POST",
            dsid: dsid,
            idmsToken: idmsToken,
            userID: userID,
            deviceID: deviceID,
            body: Data(),
            extraHeaders: extra
        )
        guard (200..<300).contains(response.statusCode) else {
            throw TwoFactorTransportError.httpStatus(response.statusCode)
        }
        let result = try parseGSAStatus(data)
        if let code = result.code, code != 0 {
            throw TwoFactorTransportError.rejectedCode(code)
        }
    }

    public func trustedPhoneNumbers(
        dsid: String,
        idmsToken: String,
        userID: String,
        deviceID: String
    ) async throws -> [TrustedPhoneNumber] {
        let (data, response) = try await perform(
            url: AuthEndpoints.phoneVerification,
            method: "GET",
            dsid: dsid,
            idmsToken: idmsToken,
            userID: userID,
            deviceID: deviceID
        )
        guard (200..<300).contains(response.statusCode),
              let parsed = try? JSONSerialization.jsonObject(with: data),
              let root = parsed as? [String: Any],
              let phones = root["trustedPhoneNumbers"] as? [[String: Any]] else {
            throw TwoFactorTransportError.malformedResponse
        }
        let trustedPhones: [TrustedPhoneNumber] = phones.compactMap { phone -> TrustedPhoneNumber? in
            guard let number = phone["id"] as? NSNumber else { return nil }
            let masked = phone["numberWithDialCode"] as? String
                ?? phone["number"] as? String
            return TrustedPhoneNumber(id: number.int64Value, maskedNumber: masked)
        }
        guard !trustedPhones.isEmpty else { throw TwoFactorTransportError.noTrustedPhone }
        return trustedPhones
    }

    public func requestSMS(
        phoneID: Int64,
        dsid: String,
        idmsToken: String,
        userID: String,
        deviceID: String
    ) async throws {
        let body = try JSONSerialization.data(withJSONObject: [
            "phoneNumber": ["id": phoneID],
            "mode": "sms"
        ])
        let (_, response) = try await perform(
            url: AuthEndpoints.phoneVerification,
            method: "PUT",
            dsid: dsid,
            idmsToken: idmsToken,
            userID: userID,
            deviceID: deviceID,
            body: body,
            contentType: "application/json"
        )
        guard (200..<300).contains(response.statusCode) else {
            throw TwoFactorTransportError.httpStatus(response.statusCode)
        }
    }

    public func verifySMSCode(
        _ code: String,
        phoneID: Int64,
        dsid: String,
        idmsToken: String,
        userID: String,
        deviceID: String
    ) async throws {
        let body = try JSONSerialization.data(withJSONObject: [
            "phoneNumber": ["id": phoneID],
            "mode": "sms",
            "securityCode": ["code": code]
        ])
        let (_, response) = try await perform(
            url: AuthEndpoints.phoneCodeVerification,
            method: "POST",
            dsid: dsid,
            idmsToken: idmsToken,
            userID: userID,
            deviceID: deviceID,
            body: body,
            contentType: "application/json"
        )
        guard (200..<300).contains(response.statusCode) else {
            if [400, 401, 403, 422].contains(response.statusCode) {
                throw TwoFactorTransportError.rejectedCode(nil)
            }
            throw TwoFactorTransportError.httpStatus(response.statusCode)
        }
    }

    private func perform(
        url: URL,
        method: String,
        dsid: String,
        idmsToken: String,
        userID: String,
        deviceID: String,
        body: Data? = nil,
        contentType: String = "application/x-plist",
        accept: String = "application/x-buddyml",
        extraHeaders: [String: String] = [:]
    ) async throws -> (Data, HTTPURLResponse) {
        guard url.scheme?.lowercased() == "https",
              ![xcodeVersion, dsid, idmsToken].contains(where: {
                  $0.contains("\r") || $0.contains("\n")
              }) else {
            throw TwoFactorTransportError.invalidConfiguration
        }
        logHandler?.record("2FA: \(method) request started")
        let anisette = try await anisetteProvider.fetch(forceRefresh: false)
        let clientInfo = self.clientInfo ?? GSATransport.fixClientInfo(anisette["X-MMe-Client-Info"])
        let userAgent = self.userAgent ?? GSATransport.userAgent(for: clientInfo)
        guard ![clientInfo, userAgent].contains(where: {
            $0.contains("\r") || $0.contains("\n")
        }) else {
            throw TwoFactorTransportError.invalidConfiguration
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.timeoutInterval = 15
        request.httpBody = body
        request.setValue(contentType, forHTTPHeaderField: "Content-Type")
        request.setValue(accept, forHTTPHeaderField: "Accept")
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("en-us", forHTTPHeaderField: "Accept-Language")
        request.setValue("com.apple.gs.xcode.auth", forHTTPHeaderField: "X-Apple-App-Info")
        request.setValue(xcodeVersion, forHTTPHeaderField: "X-Xcode-Version")
        request.setValue(clientInfo, forHTTPHeaderField: "X-Mme-Client-Info")
        request.setValue(clientInfo, forHTTPHeaderField: "X-MMe-Client-Info")
        request.setValue(Data("\(dsid):\(idmsToken)".utf8).base64EncodedString(), forHTTPHeaderField: "X-Apple-Identity-Token")
        request.setValue(dsid, forHTTPHeaderField: "X-Apple-I-DSID")
        request.setValue("close", forHTTPHeaderField: "Connection")

        for (name, value) in AnisetteHeaders.metadata(userID: userID, deviceID: deviceID) {
            request.setValue(value, forHTTPHeaderField: name)
        }
        let forwardedAnisetteHeaders: Set<String> = [
            "X-Apple-I-MD", "X-Apple-I-MD-M", "X-Apple-I-MD-LU", "X-Apple-I-MD-RINFO",
            "X-Mme-Device-Id", "X-Apple-I-Client-Time", "X-Apple-I-TimeZone",
            "X-Apple-I-SRL-NO", "X-Apple-Locale"
        ]
        for (name, value) in anisette.values where forwardedAnisetteHeaders.contains(where: {
            $0.caseInsensitiveCompare(name) == .orderedSame
        }) {
            request.setValue(value, forHTTPHeaderField: name)
        }
        if anisette["X-Apple-I-MD-LU"] == nil {
            request.setValue(Data(dsid.utf8).base64EncodedString(), forHTTPHeaderField: "X-Apple-I-MD-LU")
        }
        for (name, value) in extraHeaders {
            guard !name.contains(where: { $0.isWhitespace || $0 == ":" }),
                  !value.contains("\r"), !value.contains("\n") else {
                throw TwoFactorTransportError.invalidConfiguration
            }
            request.setValue(value, forHTTPHeaderField: name)
        }

        let (data, response) = try await urlSession.data(for: request)
        guard let response = response as? HTTPURLResponse else {
            throw TwoFactorTransportError.nonHTTPResponse
        }
        logHandler?.record("2FA: \(method) request returned HTTP \(response.statusCode)")
        return (data, response)
    }

    private func parseGSAStatus(_ data: Data) throws -> (code: Int64?, message: String?) {
        let rootObject: Any
        do {
            rootObject = try PropertyListSerialization.propertyList(from: data, options: [], format: nil)
        } catch {
            throw TwoFactorTransportError.malformedResponse
        }
        guard let root = rootObject as? [String: Any] else {
            throw TwoFactorTransportError.malformedResponse
        }
        let response = root["Response"] as? [String: Any]
            ?? root["Status"] as? [String: Any]
            ?? root
        let firstStatus = response["Status"] as? [String: Any] ?? response
        let status = firstStatus["Status"] as? [String: Any] ?? firstStatus
        let code = (status["ec"] as? NSNumber)?.int64Value
        let message = status["em"] as? String
        return (code, message)
    }
}
