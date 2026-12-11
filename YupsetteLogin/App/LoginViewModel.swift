import Combine
import Foundation
import UIKit
import YupsetteCore

@MainActor
final class LoginViewModel: ObservableObject {
    @Published private(set) var session: AppleSession?
    @Published private(set) var challenge: AuthChallenge?
    @Published private(set) var isBusy = false
    @Published var errorMessage: String?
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
        isBusy = true
        Task {
            defer { isBusy = false }
            do {
                switch try await authService.signIn(AppleIDCredentials(appleID: appleID, password: password)) {
                case .authenticated:
                    session = try await sessionStore?.load()
                case .challenge(let challenge):
                    self.challenge = challenge
                }
            } catch {
                errorMessage = Self.message(for: error)
            }
        }
    }

    func verify(code: String) {
        guard let authService, let challenge else { return }
        errorMessage = nil
        isBusy = true
        Task {
            defer { isBusy = false }
            do {
                session = try await authService.completeTwoFactor(challengeID: challenge.id, code: code)
                self.challenge = nil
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
            if let saved, !saved.isExpired { session = saved }
        } catch {
            errorMessage = Self.message(for: error)
        }
    }

    private static func message(for error: Error) -> String {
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
}
