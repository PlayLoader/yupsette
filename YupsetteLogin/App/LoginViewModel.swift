import Combine
import Foundation
import UIKit
import YupsetteCore

enum AnisetteProviderKind: String, CaseIterable, Identifiable, Hashable {
    case jsonEndpoint
    case anisetteV3

    var id: String { rawValue }

    var title: String {
        switch self {
        case .jsonEndpoint: "JSON endpoint"
        case .anisetteV3: "Anisette v3"
        }
    }
}

@MainActor
final class LoginViewModel: ObservableObject {
    @Published private(set) var session: AppleSession?
    @Published private(set) var challenge: AuthChallenge?
    @Published private(set) var isBusy = false
    @Published private(set) var successMessage: String?
    @Published var errorMessage: String?
    @Published private(set) var diagnosticDetails: String?
    @Published var anisetteEndpoint: String
    @Published var anisetteProviderKind: AnisetteProviderKind
    @Published private(set) var endpointStatus: String?
    @Published private(set) var liveLogs: [String] = []
    @Published private(set) var developerTeams: [DeveloperTeam] = []
    @Published private(set) var developerAppIDs: [DeveloperAppID] = []
    @Published private(set) var developerCertificates: [DevelopmentCertificate] = []
    @Published private(set) var certificateRequest: DevelopmentCertificateRequest?
    @Published private(set) var certificateBundle: DevelopmentCertificateBundle?
    @Published private(set) var provisioningProfile: TeamProvisioningProfile?
    @Published private(set) var provisioningProfileAppName: String?
    @Published private(set) var selectedTeamID: String?
    @Published private(set) var developerStatus: String?

    private var authService: (any AppleAuthService)?
    private var sessionStore: KeychainAppleSessionStore?
    private var anisetteProvider: (any AnisetteProvider)?
    private var authLogHandler: AuthLogHandler?
    private var configurationError: String?
    private let userID: String
    private let deviceID: String

    var liveLogText: String { liveLogs.joined(separator: "\n") }

    init() {
        let defaults = UserDefaults.standard
        if let savedUserID = defaults.string(forKey: "gsaUserID") {
            userID = savedUserID
        } else {
            let newUserID = UUID().uuidString
            defaults.set(newUserID, forKey: "gsaUserID")
            userID = newUserID
        }
        deviceID = UIDevice.current.identifierForVendor?.uuidString ?? UUID().uuidString
        let endpoint = defaults.string(forKey: "anisetteEndpoint")
            ?? (Bundle.main.object(forInfoDictionaryKey: "AnisetteEndpoint") as? String)
            ?? ""
        anisetteEndpoint = endpoint
        anisetteProviderKind = AnisetteProviderKind(rawValue: defaults.string(forKey: "anisetteProviderKind") ?? "") ?? .jsonEndpoint
        configureService(endpoint: anisetteEndpoint, kind: anisetteProviderKind)
        if authService != nil { Task { await restoreSession() } }
    }

    func clearLiveLogs() {
        liveLogs.removeAll()
    }

    private func appendLiveLog(_ message: String) {
        let timestamp = Date.now.formatted(date: .omitted, time: .standard)
        liveLogs.append("[\(timestamp)] \(message)")
        if liveLogs.count > 300 { liveLogs.removeFirst(liveLogs.count - 300) }
    }

    func saveAnisetteEndpoint() {
        let value = anisetteEndpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        anisetteEndpoint = value
        UserDefaults.standard.set(value, forKey: "anisetteEndpoint")
        UserDefaults.standard.set(anisetteProviderKind.rawValue, forKey: "anisetteProviderKind")
        endpointStatus = nil
        errorMessage = nil
        successMessage = nil
        diagnosticDetails = nil
        appendLiveLog("Saving \(anisetteProviderKind.title) configuration")
        configureService(endpoint: value, kind: anisetteProviderKind)
        if authService != nil {
            appendLiveLog("\(anisetteProviderKind.title) configuration saved")
            endpointStatus = "Anisette provider saved."
        } else {
            errorMessage = configurationError
            appendLiveLog("Anisette provider configuration failed")
        }
    }

    func signIn(appleID: String, password: String) {
        guard let authService else {
            errorMessage = configurationError ?? "Anisette provider is not configured in the app."
            return
        }
        errorMessage = nil
        successMessage = nil
        diagnosticDetails = nil
        appendLiveLog("Sign-in requested")
        isBusy = true
        Task {
            defer { isBusy = false }
            do {
                switch try await authService.signIn(AppleIDCredentials(appleID: appleID, password: password)) {
                case .authenticated:
                    guard let savedSession = try await sessionStore?.load() else {
                        throw AuthCoreError.malformedResponse("Login completed without a saved session")
                    }
                    session = savedSession
                    successMessage = "Signed in successfully. Your session is saved on this device."
                    appendLiveLog("Sign-in completed successfully")
                    await refreshDeveloperData()
                case .challenge(let challenge):
                    self.challenge = challenge
                    appendLiveLog("Sign-in requires two-factor verification (\(challenge.method == .sms ? "SMS" : "trusted device"))")
                }
            } catch {
                errorMessage = Self.message(for: error)
                successMessage = nil
                diagnosticDetails = Self.diagnosticDetails(for: error)
                appendLiveLog("Sign-in failed; see diagnostics for safe response details")
            }
        }
    }

    func verify(code: String) {
        guard let authService, let challenge else { return }
        errorMessage = nil
        diagnosticDetails = nil
        appendLiveLog("Submitting two-factor verification")
        isBusy = true
        Task {
            defer { isBusy = false }
            do {
                session = try await authService.completeTwoFactor(challengeID: challenge.id, code: code)
                self.challenge = nil
                successMessage = "Two-factor verification complete. You are signed in."
                appendLiveLog("Two-factor verification succeeded")
                await refreshDeveloperData()
            } catch {
                errorMessage = Self.message(for: error)
                successMessage = nil
                diagnosticDetails = Self.diagnosticDetails(for: error)
                appendLiveLog("Two-factor verification failed")
            }
        }
    }

    func switchTwoFactorToSMS() {
        guard let authService, let challenge else { return }
        errorMessage = nil
        isBusy = true
        Task {
            defer { isBusy = false }
            do {
                self.challenge = try await authService.switchTwoFactorToSMS(challengeID: challenge.id)
                appendLiveLog("Switched to SMS verification")
            } catch {
                errorMessage = Self.message(for: error)
                appendLiveLog("Could not switch to SMS verification")
            }
        }
    }

    func resendTwoFactorCode() {
        guard let authService, let challenge else { return }
        errorMessage = nil
        isBusy = true
        Task {
            defer { isBusy = false }
            do {
                try await authService.resendTwoFactorCode(challengeID: challenge.id)
                appendLiveLog("Requested another verification code")
            } catch {
                errorMessage = Self.message(for: error)
                appendLiveLog("Could not request another verification code")
            }
        }
    }

    func cancelChallenge() {
        appendLiveLog("Two-factor challenge cancelled")
        challenge = nil
        errorMessage = nil
        Task { try? await authService?.signOut() }
    }

    private func configureService(endpoint endpointString: String, kind: AnisetteProviderKind) {
        authService = nil
        sessionStore = nil
        anisetteProvider = nil
        authLogHandler = nil
        configurationError = nil
        guard let endpoint = URL(string: endpointString.trimmingCharacters(in: .whitespacesAndNewlines)),
              endpoint.scheme?.lowercased() == "https",
              endpoint.host != nil else {
            configurationError = "Enter a valid HTTPS Anisette URL."
            return
        }
        do {
            let logHandler = AuthLogHandler { [weak self] message in
                Task { @MainActor [weak self] in self?.appendLiveLog(message) }
            }
            authLogHandler = logHandler
            let anisette: any AnisetteProvider
            switch kind {
            case .jsonEndpoint:
                anisette = try RemoteAnisetteProvider(endpoint: endpoint, logHandler: logHandler)
            case .anisetteV3:
                let stateStore = KeychainAnisetteV3StateStore(
                    service: Bundle.main.bundleIdentifier ?? "YupsetteLogin",
                    account: "anisette-v3-state"
                )
                anisette = try RemoteAnisetteV3Provider(
                    server: endpoint,
                    stateStore: stateStore,
                    logHandler: logHandler
                )
            }
            anisetteProvider = anisette
            let gsa = GSATransport(
                anisetteProvider: anisette, userID: userID, deviceID: deviceID, logHandler: logHandler
            )
            let twoFactor = TwoFactorTransport(anisetteProvider: anisette, logHandler: logHandler)
            let store = KeychainAppleSessionStore(service: Bundle.main.bundleIdentifier ?? "YupsetteLogin")
            sessionStore = store
            authService = FortivaAppleAuthService(
                gsa: gsa,
                twoFactor: twoFactor,
                anisetteProvider: anisette,
                sessionStore: store,
                userID: userID,
                deviceID: deviceID,
                logHandler: logHandler
            )
        } catch {
            configurationError = Self.message(for: error)
            appendLiveLog("\(kind.title) provider configuration failed")
        }
    }

    private func restoreSession() async {
        do {
            let saved = try await sessionStore?.load()
            if let saved, !saved.isExpired {
                session = saved
                successMessage = "Signed in session restored from this device."
                await refreshDeveloperData()
            }
        } catch {
            errorMessage = Self.message(for: error)
        }
    }

    func refreshDeveloperData() async {
        guard let session, let anisetteProvider else {
            developerStatus = "Sign in to load Developer Services data."
            return
        }
        isBusy = true
        defer { isBusy = false }
        developerStatus = "Loading teams…"
        appendLiveLog("Loading Apple Developer teams")
        do {
            let client = DeveloperServicesClient(
                session: session,
                anisetteProvider: anisetteProvider,
                logHandler: authLogHandler
            )
            let teams = try await client.listTeams()
            developerTeams = teams
            guard !teams.isEmpty else {
                developerAppIDs = []
                selectedTeamID = nil
                developerStatus = "No developer teams are available for this account."
                return
            }
            let chosen = teams.first(where: { $0.id == session.teamID }) ?? teams[0]
            selectedTeamID = chosen.id
            var updatedSession = session
            updatedSession.teamID = chosen.id
            updatedSession.teamName = chosen.name
            self.session = updatedSession
            try await sessionStore?.save(updatedSession)
            developerStatus = "Loading App IDs for \(chosen.name)…"
            developerAppIDs = try await client.listAppIDs(teamID: chosen.id)
            developerStatus = "Loaded \(developerAppIDs.count) App IDs."
            appendLiveLog("Loaded \(teams.count) teams and \(developerAppIDs.count) App IDs")
        } catch {
            developerStatus = Self.message(for: error)
            appendLiveLog("Developer Services read failed: \(error.localizedDescription)")
        }
    }

    func selectDeveloperTeam(_ teamID: String) async {
        guard let session, let anisetteProvider,
              let team = developerTeams.first(where: { $0.id == teamID }) else { return }
        selectedTeamID = teamID
        certificateRequest = nil
        certificateBundle = nil
        provisioningProfile = nil
        provisioningProfileAppName = nil
        developerCertificates = []
        var updatedSession = session
        updatedSession.teamID = team.id
        updatedSession.teamName = team.name
        self.session = updatedSession
        try? await sessionStore?.save(updatedSession)
        isBusy = true
        developerStatus = "Loading App IDs for \(team.name)…"
        defer { isBusy = false }
        do {
            let client = DeveloperServicesClient(
                session: updatedSession,
                anisetteProvider: anisetteProvider,
                logHandler: authLogHandler
            )
            developerAppIDs = try await client.listAppIDs(teamID: team.id)
            developerStatus = "Loaded \(developerAppIDs.count) App IDs."
            appendLiveLog("Loaded \(developerAppIDs.count) App IDs for team \(team.id)")
        } catch {
            developerAppIDs = []
            developerStatus = Self.message(for: error)
            appendLiveLog("App ID lookup failed: \(error.localizedDescription)")
        }
    }

    func refreshDevelopmentCertificates() async {
        guard let session, let anisetteProvider, let selectedTeamID else {
            developerStatus = "Select a developer team first."
            return
        }
        isBusy = true
        defer { isBusy = false }
        developerStatus = "Loading development certificates…"
        appendLiveLog("Loading development certificates for team \(selectedTeamID)")
        do {
            let client = DeveloperServicesClient(session: session, anisetteProvider: anisetteProvider, logHandler: authLogHandler)
            developerCertificates = try await client.listDevelopmentCertificates(teamID: selectedTeamID)
            developerStatus = "Loaded \(developerCertificates.count) development certificates."
            appendLiveLog("Loaded \(developerCertificates.count) development certificates")
        } catch {
            developerStatus = Self.message(for: error)
            appendLiveLog("Development certificate lookup failed: \(error.localizedDescription)")
        }
    }

    func requestDevelopmentCertificate() async {
        guard let session, let anisetteProvider, let selectedTeamID else {
            developerStatus = "Select a developer team first."
            return
        }
        isBusy = true
        defer { isBusy = false }
        developerStatus = "Creating a local key and requesting a certificate…"
        appendLiveLog("Submitting development certificate request")
        do {
            let client = DeveloperServicesClient(session: session, anisetteProvider: anisetteProvider, logHandler: authLogHandler)
            certificateRequest = try await client.submitDevelopmentCertificateRequest(
                teamID: selectedTeamID,
                machineName: "Yupsette iOS"
            )
            certificateBundle = nil
            developerStatus = "Certificate request submitted. Fetch the certificate when Apple publishes it."
            appendLiveLog("Certificate request submitted; private key remains in memory")
        } catch {
            developerStatus = Self.message(for: error)
            appendLiveLog("Development certificate request failed: \(error.localizedDescription)")
        }
    }

    func fetchDevelopmentCertificate() async {
        guard let session, let anisetteProvider, let certificateRequest else {
            developerStatus = "Submit a certificate request first."
            return
        }
        isBusy = true
        defer { isBusy = false }
        developerStatus = "Fetching the requested certificate…"
        appendLiveLog("Fetching certificate \(certificateRequest.certificateID)")
        do {
            let client = DeveloperServicesClient(session: session, anisetteProvider: anisetteProvider, logHandler: authLogHandler)
            certificateBundle = try await client.fetchDevelopmentCertificate(for: certificateRequest)
            developerStatus = "Certificate fetched. Export the certificate and matching private key."
            appendLiveLog("Development certificate fetched; certificate and private key are held in memory")
            await refreshDevelopmentCertificates()
        } catch {
            developerStatus = Self.message(for: error)
            appendLiveLog("Certificate fetch failed: \(error.localizedDescription)")
        }
    }

    func downloadProvisioningProfile(for appID: DeveloperAppID) async {
        guard let session, let anisetteProvider, let selectedTeamID else {
            developerStatus = "Select a developer team first."
            return
        }
        isBusy = true
        defer { isBusy = false }
        developerStatus = "Downloading profile for \(appID.bundleIdentifier)…"
        appendLiveLog("Downloading provisioning profile for \(appID.bundleIdentifier)")
        do {
            let client = DeveloperServicesClient(session: session, anisetteProvider: anisetteProvider, logHandler: authLogHandler)
            provisioningProfile = try await client.downloadProvisioningProfile(appID: appID, teamID: selectedTeamID)
            provisioningProfileAppName = appID.bundleIdentifier
            developerStatus = "Downloaded mobileprovision (\(provisioningProfile?.encodedProfile.count ?? 0) bytes)."
            appendLiveLog("Provisioning profile downloaded; \(provisioningProfile?.encodedProfile.count ?? 0) bytes")
        } catch {
            developerStatus = Self.message(for: error)
            appendLiveLog("Provisioning profile download failed: \(error.localizedDescription)")
        }
    }

    private static func message(for error: Error) -> String {
        if let error = error as? AnisetteV3Error {
            switch error {
            case .invalidServer:
                return "Anisette v3 server must be a valid HTTPS URL."
            case .httpStatus(let status):
                return "Anisette v3 server returned HTTP \(status)."
            case .responseTooLarge:
                return "Anisette v3 server response is too large."
            case .invalidClientInfo:
                return "Anisette v3 server returned invalid client information."
            case .invalidProvisioningLookup:
                return "Apple returned invalid Anisette provisioning details."
            case .appleProvisioningFailed(let detail):
                return "Apple Anisette provisioning failed: \(detail)"
            case .provisioningFailed(let detail):
                return "Anisette v3 provisioning failed: \(detail)"
            case .unexpectedMessage(let detail):
                return "Anisette v3 server returned an unexpected response: \(detail)"
            case .headersFailed(let detail):
                return "Anisette v3 could not provide authentication headers: \(detail)"
            case .timedOut:
                return "Anisette v3 provisioning timed out. Check the server and try again."
            }
        }
        if let error = error as? RemoteAnisetteError {
            switch error {
            case .invalidEndpoint:
                return "Anisette URL must be a valid HTTPS URL."
            case .invalidRequestHeader:
                return "Anisette provider request headers are invalid."
            case .nonHTTPResponse:
                return "Anisette provider did not return an HTTP response."
            case .httpStatus(let status):
                return "Anisette provider returned HTTP \(status). Check the URL and provider availability."
            case .responseTooLarge:
                return "Anisette provider response is too large."
            case .invalidJSON:
                return "Anisette provider must return a JSON object of string headers."
            case .missingRequiredHeader(let name):
                return "Anisette response is missing the required \(name) header."
            }
        }
        if let error = error as? GSATransportError {
            switch error {
            case .invalidOperation:
                return "Apple sign-in sent an invalid operation."
            case .invalidEndpoint:
                return "Apple sign-in endpoint configuration is invalid."
            case .invalidHeader:
                return "Apple sign-in request contains an invalid header."
            case .nonHTTPResponse:
                return "Apple sign-in endpoint did not return an HTTP response."
            case .httpStatus(let status):
                return "Apple sign-in returned HTTP \(status). Check the Anisette response and try again."
            case .rateLimited:
                return "Apple rate-limited this sign-in. Wait a bit and try again."
            case .serverError(let status):
                return "Apple sign-in is temporarily unavailable (HTTP \(status))."
            case .responseTooLarge:
                return "Apple sign-in response is too large."
            case .malformedPropertyList:
                return "Apple returned an unexpected sign-in response."
            case .unexpectedResponse(let status, let contentType, let keys):
                return "Apple returned an unexpected sign-in response (HTTP \(status), keys: \(keys.joined(separator: ", ")))."
            }
        }
        if let error = error as? TwoFactorTransportError {
            switch error {
            case .invalidConfiguration:
                return "Two-factor request configuration is invalid."
            case .nonHTTPResponse:
                return "Two-factor service did not return an HTTP response."
            case .httpStatus(let status):
                return "Two-factor service returned HTTP \(status)."
            case .malformedResponse:
                return "Two-factor service returned an unexpected response."
            case .noTrustedPhone:
                return "No trusted phone number is available for verification."
            case .rejectedCode:
                return "Apple rejected the verification code."
            }
        }
        if let error = error as? SrpAuthenticationError {
            switch error {
            case .serverRejected(let code, let detail):
                return detail.map { "Apple sign-in rejected the request (\(code)): \($0)" }
                    ?? "Apple sign-in rejected the request (\(code))."
            case .serverProofRejected:
                return "Apple's SRP proof did not match. Check the Apple ID and password, then try again."
            case .serverProofMissing:
                return "Apple's sign-in response did not include the SRP proof."
            default:
                return "Apple sign-in could not complete SRP authentication: \(error)."
            }
        }
        if let error = error as? URLError {
            return "Network error (\(error.code.rawValue)): \(error.localizedDescription)"
        }
        guard let authError = error as? AuthCoreError else { return error.localizedDescription }
        switch authError {
        case AuthCoreError.invalidCredentials:
            return "Enter your Apple ID and password."
        case AuthCoreError.challengeRejected:
            return "That verification code was rejected. Check it and try again."
        case AuthCoreError.anisetteUnavailable:
            return "Anisette data is unavailable. Check your provider and try again."
        case AuthCoreError.sessionExpired:
            return "Your session expired. Sign in again."
        default:
            return error.localizedDescription
        }
    }

    private static func diagnosticDetails(for error: Error) -> String {
        if let error = error as? GSATransportError,
           case .malformedPropertyList(let operation, let status, let contentType, let count, let prefix, let hint) = error {
            return "GSA diagnostic log\nOperation: \(operation)\nHTTP status: \(status)\nContent-Type: \(contentType ?? "unknown")\nResponse bytes: \(count)\nDetected format: \(hint)\nFirst 16 bytes (hex): \(prefix)\nParser: PropertyListSerialization rejected the response\nBody: omitted to protect authentication data"
        }
        if let error = error as? GSATransportError,
           case .unexpectedResponse(let status, let contentType, let keys) = error {
            return "GSA response format mismatch\nHTTP status: \(status)\nContent-Type: \(contentType ?? "unknown")\nTop-level plist keys: \(keys.joined(separator: ", "))"
        }
        if let error = error as? GSATransportError {
            return "GSA transport: \(error)"
        }
        if let error = error as? SrpAuthenticationError {
            return "SRP authentication: \(error)"
        }
        if let error = error as? URLError {
            return "Network error code: \(error.code.rawValue)"
        }
        return String(describing: error)
    }
}
