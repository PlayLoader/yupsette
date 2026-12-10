import Foundation
import Combine
import UIKit
import YupsetteCore

@MainActor
final class LoginViewModel: ObservableObject {
    @Published var anisetteEndpoint = UserDefaults.standard.string(forKey: "anisetteEndpoint") ?? ""
    @Published private(set) var session: AppleSession?
    @Published private(set) var challenge: AuthChallenge?
    @Published private(set) var isBusy = false
    @Published var errorMessage: String?
    @Published var needsConfiguration = false

    private var authService: (any AppleAuthService)?
    private var sessionStore: KeychainAppleSessionStore?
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
        configureService(reportErrors: false)
        if authService != nil {
            Task { await restoreSession() }
        }
    }

    func saveConfiguration() {
        errorMessage = nil
        guard configureService() else { return }
        UserDefaults.standard.set(anisetteEndpoint, forKey: "anisetteEndpoint")
        needsConfiguration = false
        Task { await restoreSession() }
    }

    func signIn(appleID: String, password: String) {
        guard let authService else { return }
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
        Task { await authService?.signOut() }
    }

    func signOut() async {
        do {
            try await authService?.signOut()
            session = nil
            challenge = nil
            errorMessage = nil
        } catch {
            errorMessage = Self.message(for: error)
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

    @discardableResult
    private func configureService(reportErrors: Bool = true) -> Bool {
        guard let endpoint = URL(string: anisetteEndpoint.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            needsConfiguration = true
            if reportErrors { errorMessage = "Enter a valid HTTPS Anisette endpoint." }
            return false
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
            needsConfiguration = false
            return true
        } catch {
            needsConfiguration = true
            if reportErrors { errorMessage = "Anisette endpoint must use HTTPS and have a valid host." }
            return false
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
        default: return error.localizedDescription
        }
    }
}
