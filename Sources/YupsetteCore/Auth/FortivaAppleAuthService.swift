import Foundation

/// Coordinates SRP, 2FA, and device-only session storage. Pending credentials
/// stay in memory only while a challenge is open.
public actor FortivaAppleAuthService: AppleAuthService {
    private struct PendingChallenge {
        var challenge: AuthChallenge
        let appleID: String
        var password: Data
        let dsid: String
        let idmsToken: String
        var phoneID: Int64?
        var attempts: Int
        var codeVerified: Bool
    }

    private let gsa: any GSARequesting
    private let twoFactor: TwoFactorTransport
    private let anisetteProvider: any AnisetteProvider
    private let sessionStore: any AppleSessionStore
    private let userID: String
    private let deviceID: String
    private let srpFlow: SrpAuthenticationFlow
    private let logHandler: AuthLogHandler?
    private var pendingChallenges: [String: PendingChallenge] = [:]

    public init(
        gsa: any GSARequesting,
        twoFactor: TwoFactorTransport,
        anisetteProvider: any AnisetteProvider,
        sessionStore: any AppleSessionStore,
        userID: String,
        deviceID: String,
        logHandler: AuthLogHandler? = nil
    ) {
        self.gsa = gsa
        self.twoFactor = twoFactor
        self.anisetteProvider = anisetteProvider
        self.sessionStore = sessionStore
        self.userID = userID
        self.deviceID = deviceID
        self.logHandler = logHandler
        self.srpFlow = SrpAuthenticationFlow(logHandler: logHandler)
    }

    public func signIn(_ credentials: AppleIDCredentials) async throws -> AuthFlowResult {
        guard !credentials.appleID.isEmpty, !credentials.password.isEmpty else {
            throw AuthCoreError.invalidCredentials
        }
        logHandler?.record("Sign-in: credentials present; starting SRP exchange")
        let exchange = try await srpFlow.authenticate(
            using: gsa,
            appleID: credentials.appleID,
            password: credentials.password
        )
        let postSRP = try FortivaPostSRPResponse.decode(
            response: exchange.response,
            sessionKey: exchange.sessionKey
        )

        if postSRP.requiresTwoFactor {
            let challenge = try await createChallenge(
                postSRP: postSRP,
                response: exchange.response,
                appleID: credentials.appleID,
                password: credentials.password
            )
            logHandler?.record("Sign-in: two-factor challenge required (\(challenge.method == .sms ? "SMS" : "trusted device"))")
            return .challenge(challenge)
        }

        let session = try await makeSession(
            appleID: credentials.appleID,
            postSRP: postSRP
        )
        try await sessionStore.save(session)
        logHandler?.record("Sign-in: session saved to device Keychain")
        return .authenticated
    }

    public func completeTwoFactor(challengeID: String, code: String) async throws -> AppleSession {
        guard var pending = pendingChallenges[challengeID],
              pending.challenge.id == challengeID else {
            throw AuthCoreError.challengeRejected
        }
        guard code.count == 6, code.allSatisfy({ $0 >= "0" && $0 <= "9" }) else {
            throw AuthCoreError.challengeRejected
        }
        guard pending.attempts < 3 else {
            discardPendingChallenge(challengeID)
            throw AuthCoreError.challengeRejected
        }

        logHandler?.record("2FA: verifying submitted code")
        if !pending.codeVerified {
            do {
                switch pending.challenge.method {
                case .trustedDevice:
                    try await twoFactor.verifyTrustedDeviceCode(
                        code,
                        dsid: pending.dsid,
                        idmsToken: pending.idmsToken,
                        userID: userID,
                        deviceID: deviceID
                    )
                case .sms:
                    guard let phoneID = pending.phoneID else {
                        throw AuthCoreError.challengeRejected
                    }
                    try await twoFactor.verifySMSCode(
                        code,
                        phoneID: phoneID,
                        dsid: pending.dsid,
                        idmsToken: pending.idmsToken,
                        userID: userID,
                        deviceID: deviceID
                    )
                }
                pending.codeVerified = true
                pendingChallenges[challengeID] = pending
            } catch TwoFactorTransportError.rejectedCode(_) {
                pending.attempts += 1
                pendingChallenges[challengeID] = pending
                throw AuthCoreError.challengeRejected
            }
        }

        guard let password = String(data: pending.password, encoding: .utf8) else {
            throw AuthCoreError.invalidCredentials
        }
        let exchange = try await srpFlow.authenticate(
            using: gsa,
            appleID: pending.appleID,
            password: password
        )
        let postSRP = try FortivaPostSRPResponse.decode(
            response: exchange.response,
            sessionKey: exchange.sessionKey
        )
        guard !postSRP.requiresTwoFactor else {
            throw AuthCoreError.challengeRejected
        }
        let session = try await makeSession(appleID: pending.appleID, postSRP: postSRP)
        try await sessionStore.save(session)
        logHandler?.record("2FA: session saved to device Keychain")
        Self.erase(&pending.password)
        pendingChallenges.removeValue(forKey: challengeID)
        return session
    }

    public func switchTwoFactorToSMS(challengeID: String) async throws -> AuthChallenge {
        guard var pending = pendingChallenges[challengeID] else {
            throw AuthCoreError.challengeRejected
        }
        logHandler?.record("2FA: looking up trusted phone numbers")
        let phones = try await twoFactor.trustedPhoneNumbers(
            dsid: pending.dsid,
            idmsToken: pending.idmsToken,
            userID: userID,
            deviceID: deviceID
        )
        guard let phone = phones.first else { throw TwoFactorTransportError.noTrustedPhone }
        logHandler?.record("2FA: requesting SMS code")
        try await twoFactor.requestSMS(
            phoneID: phone.id,
            dsid: pending.dsid,
            idmsToken: pending.idmsToken,
            userID: userID,
            deviceID: deviceID
        )
        pending.phoneID = phone.id
        pending.challenge = AuthChallenge(
            id: challengeID,
            method: .sms,
            maskedDestination: phone.maskedNumber
        )
        pendingChallenges[challengeID] = pending
        return pending.challenge
    }

    public func resendTwoFactorCode(challengeID: String) async throws {
        guard let pending = pendingChallenges[challengeID] else {
            throw AuthCoreError.challengeRejected
        }
        switch pending.challenge.method {
        case .trustedDevice:
            _ = try await twoFactor.sendTrustedDeviceCode(
                dsid: pending.dsid,
                idmsToken: pending.idmsToken,
                userID: userID,
                deviceID: deviceID
            )
        case .sms:
            guard let phoneID = pending.phoneID else {
                throw TwoFactorTransportError.noTrustedPhone
            }
            try await twoFactor.requestSMS(
                phoneID: phoneID,
                dsid: pending.dsid,
                idmsToken: pending.idmsToken,
                userID: userID,
                deviceID: deviceID
            )
        }
    }

    public func signOut() async throws {
        erasePendingChallenges()
        try await sessionStore.clear()
    }

    private func createChallenge(
        postSRP: FortivaPostSRPResponse,
        response: [String: PropertyListValue],
        appleID: String,
        password: String
    ) async throws -> AuthChallenge {
        guard let dsid = postSRP.dsid, let idmsToken = postSRP.idmsToken else {
            throw AuthCoreError.malformedResponse("2FA response missing identity tokens")
        }
        let authType = postSRP.authType ?? "trustedDeviceSecondaryAuth"
        let method: AuthChallenge.Method = authType == "smsSecondaryAuth" ? .sms : .trustedDevice
        let challengeID = UUID().uuidString
        var phoneID: Int64?
        var maskedDestination: String?

        if method == .sms {
            let phones = try await twoFactor.trustedPhoneNumbers(
                dsid: dsid,
                idmsToken: idmsToken,
                userID: userID,
                deviceID: deviceID
            )
            guard let phone = phones.first else { throw TwoFactorTransportError.noTrustedPhone }
            phoneID = phone.id
            maskedDestination = phone.maskedNumber
            try await twoFactor.requestSMS(
                phoneID: phone.id,
                dsid: dsid,
                idmsToken: idmsToken,
                userID: userID,
                deviceID: deviceID
            )
        } else {
            let statusCode = integer(postSRP.status["hsc"])
            let hasExplicitAuthType = response["au"] != nil
                || postSRP.status["au"] != nil
                || postSRP.securePayload["au"] != nil
            let alreadySent = statusCode == 409 && !hasExplicitAuthType
            if !alreadySent {
                // yeah, Apple's push endpoint can fail to confirm delivery even when the code is on its way.
                _ = try? await twoFactor.sendTrustedDeviceCode(
                    dsid: dsid,
                    idmsToken: idmsToken,
                    userID: userID,
                    deviceID: deviceID
                )
            }
        }

        let challenge = AuthChallenge(
            id: challengeID,
            method: method,
            maskedDestination: maskedDestination
        )
        pendingChallenges[challengeID] = PendingChallenge(
            challenge: challenge,
            appleID: appleID,
            password: Data(password.utf8),
            dsid: dsid,
            idmsToken: idmsToken,
            phoneID: phoneID,
            attempts: 0,
            codeVerified: false
        )
        return challenge
    }

    private func makeSession(
        appleID: String,
        postSRP: FortivaPostSRPResponse
    ) async throws -> AppleSession {
        guard let dsid = postSRP.dsid, !dsid.isEmpty else {
            throw AuthCoreError.malformedResponse("SRP response missing DSID")
        }
        let token = try await srpFlow.xcodeAppTokenInfo(using: gsa, postSRP: postSRP)
        let now = Date.now
        let fallback = now.addingTimeInterval(7 * 24 * 60 * 60)
        let expiresAt = token.expiresAt.flatMap { $0 > now ? $0 : nil } ?? fallback
        let anisette = try? await anisetteProvider.fetch(forceRefresh: false)
        return AppleSession(
            appleID: appleID,
            dsid: dsid,
            sessionToken: token.token,
            userID: userID,
            deviceID: deviceID,
            createdAt: now,
            expiresAt: expiresAt,
            tokenIssuedAt: now,
            anisetteHeaders: anisette
        )
    }

    private func integer(_ value: PropertyListValue?) -> Int64? {
        switch value {
        case .integer(let value): return value
        case .real(let value) where value.isFinite: return Int64(exactly: value)
        default: return nil
        }
    }

    private static func erase(_ data: inout Data) {
        if !data.isEmpty { data.resetBytes(in: 0..<data.count) }
        data.removeAll(keepingCapacity: false)
    }

    private func erasePendingChallenges() {
        for id in Array(pendingChallenges.keys) {
            guard var pending = pendingChallenges[id] else { continue }
            Self.erase(&pending.password)
        }
        pendingChallenges.removeAll()
    }

    private func discardPendingChallenge(_ id: String) {
        guard var pending = pendingChallenges.removeValue(forKey: id) else { return }
        Self.erase(&pending.password)
    }
}
