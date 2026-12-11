import Combine
import Foundation
import UIKit
import YupsetteCore

@MainActor
final class LoginViewModel: ObservableObject {
    @Published private(set) var session: AppleSession?
    @Published private(set) var challenge: AuthChallenge?
    @Published private(set) var isBusy = false
    @Published private(set) var successMessage: String?
    @Published var errorMessage: String?
    @Published private(set) var diagnosticDetails: String?
    @Published var anisetteEndpoint: String
    @Published private(set) var endpointStatus: String?

    private var authService: (any AppleAuthService)?
    private var sessionStore: KeychainAppleSessionStore?
    private var configurationError: String?
    private let userID: String
    private let deviceID: String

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
        configureService(endpoint: anisetteEndpoint)
        if authService != nil { Task { await restoreSession() } }
    }

    func saveAnisetteEndpoint() {
        let value = anisetteEndpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        anisetteEndpoint = value
        UserDefaults.standard.set(value, forKey: "anisetteEndpoint")
        endpointStatus = nil
        errorMessage = nil
        successMessage = nil
        diagnosticDetails = nil
        configureService(endpoint: value)
        if authService != nil {
            endpointStatus = "Anisette URL saved."
        } else {
            errorMessage = configurationError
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
                case .challenge(let challenge):
                    self.challenge = challenge
                }
            } catch {
                errorMessage = Self.message(for: error)
                successMessage = nil
                diagnosticDetails = Self.diagnosticDetails(for: error)
            }
        }
    }

    func verify(code: String) {
        guard let authService, let challenge else { return }
        errorMessage = nil
        diagnosticDetails = nil
        isBusy = true
        Task {
            defer { isBusy = false }
            do {
                session = try await authService.completeTwoFactor(challengeID: challenge.id, code: code)
                self.challenge = nil
                successMessage = "Two-factor verification complete. You are signed in."
            } catch {
                errorMessage = Self.message(for: error)
                successMessage = nil
                diagnosticDetails = Self.diagnosticDetails(for: error)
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
            } catch {
                errorMessage = Self.message(for: error)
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
            } catch {
                errorMessage = Self.message(for: error)
            }
        }
    }

    func cancelChallenge() {
        challenge = nil
        errorMessage = nil
        Task { try? await authService?.signOut() }
    }

    private func configureService(endpoint endpointString: String) {
        authService = nil
        sessionStore = nil
        configurationError = nil
        guard let endpoint = URL(string: endpointString.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            configurationError = "Enter a valid HTTPS Anisette URL."
            return
        }
        do {
            let anisette = try RemoteAnisetteProvider(endpoint: endpoint)
            let gsa = GSATransport(anisetteProvider: anisette, userID: userID, deviceID: deviceID)
            let twoFactor = TwoFactorTransport(anisetteProvider: anisette)
            let store = KeychainAppleSessionStore(service: Bundle.main.bundleIdentifier ?? "YupsetteLogin")
            sessionStore = store
            authService = FortivaAppleAuthService(
                gsa: gsa,
                twoFactor: twoFactor,
                anisetteProvider: anisette,
                sessionStore: store,
                userID: userID,
                deviceID: deviceID
            )
        } catch {
            configurationError = "Anisette URL must be a valid HTTPS URL."
        }
    }

    private func restoreSession() async {
        do {
            let saved = try await sessionStore?.load()
            if let saved, !saved.isExpired {
                session = saved
                successMessage = "Signed in session restored from this device."
            }
        } catch {
            errorMessage = Self.message(for: error)
        }
    }

    private static func message(for error: Error) -> String {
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
