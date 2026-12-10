import SwiftUI
import YupsetteCore

struct LoginView: View {
    @ObservedObject var model: LoginViewModel
    @State private var appleID = ""
    @State private var password = ""

    var body: some View {
        NavigationView {
            VStack(spacing: 28) {
                Spacer()
                VStack(spacing: 10) {
                    Image(systemName: "person.crop.circle.badge.checkmark")
                        .font(.system(size: 54, weight: .light))
                        .foregroundStyle(.cyan)
                    Text("Sign in")
                        .font(.largeTitle.bold())
                    Text("Connect your Apple Developer account")
                        .foregroundStyle(.secondary)
                }

                VStack(spacing: 14) {
                    TextField("Apple ID", text: $appleID)
                        .textContentType(.username)
                        .keyboardType(.emailAddress)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .loginField()
                    SecureField("Password", text: $password)
                        .textContentType(.password)
                        .loginField()
                        .onSubmit { model.signIn(appleID: appleID, password: password) }

                    if let error = model.errorMessage { ErrorBanner(message: error) }

                    Button {
                        model.signIn(appleID: appleID, password: password)
                    } label: {
                        HStack {
                            if model.isBusy { ProgressView().tint(.black) }
                            Text(model.isBusy ? "Signing in…" : "Continue")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 15)
                        .background(Color.cyan, in: RoundedRectangle(cornerRadius: 14))
                        .foregroundStyle(.black)
                    }
                    .disabled(model.isBusy || appleID.isEmpty || password.isEmpty)
                }

                Spacer()
                Text("Your password is used for sign-in and is not saved by this app.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .padding(24)
            .onChange(of: model.challenge?.id) { challengeID in
                if challengeID != nil { password = "" }
            }
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button {
                        model.needsConfiguration = true
                    } label: {
                        Image(systemName: "gearshape")
                    }
                    .accessibilityLabel("Anisette settings")
                }
            }
            .sheet(item: Binding<ChallengeSheet?>(
                get: { model.challenge.map { ChallengeSheet(challenge: $0) } },
                set: { item in
                    if item == nil, model.challenge != nil { model.cancelChallenge() }
                }
            )) { item in
                TwoFactorView(model: model, challenge: item.challenge)
            }
        }
    }
}

private struct ChallengeSheet: Identifiable, Equatable {
    let challenge: AuthChallenge
    var id: String { challenge.id }
}

struct TwoFactorView: View {
    @ObservedObject var model: LoginViewModel
    let challenge: AuthChallenge
    @State private var code = ""

    private var destination: String {
        if let masked = challenge.maskedDestination { return "Code sent to \(masked)" }
        return challenge.method == .trustedDevice ? "Check your trusted Apple device" : "Enter your verification code"
    }

    var body: some View {
        VStack(spacing: 20) {
            Image(systemName: "lock.shield")
                .font(.system(size: 38))
                .foregroundStyle(.cyan)
            Text("Two-factor authentication")
                .font(.title2.bold())
            Text(destination).foregroundStyle(.secondary)
            TextField("6-digit code", text: $code)
                .keyboardType(.numberPad)
                .textContentType(.oneTimeCode)
                .multilineTextAlignment(.center)
                .font(.title2.monospacedDigit())
                .loginField()
                .onChange(of: code) { value in
                    code = String(value.filter(\.isNumber).prefix(6))
                }
            if let error = model.errorMessage { ErrorBanner(message: error) }
            Button("Verify") { model.verify(code: code) }
                .buttonStyle(PrimaryLoginButtonStyle())
                .disabled(model.isBusy || code.count != 6)
        }
        .padding(24)
    }
}

struct AnisetteSetupView: View {
    @ObservedObject var model: LoginViewModel

    var body: some View {
        NavigationView {
            Form {
                Section("Remote Anisette provider") {
                    TextField("https://example.com/anisette", text: $model.anisetteEndpoint)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Text("The endpoint must return a JSON object of string headers, including X-Apple-I-MD-M.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                if let error = model.errorMessage { ErrorBanner(message: error) }
                Section {
                    Button("Save provider") { model.saveConfiguration() }
                        .disabled(model.isBusy)
                }
            }
            .navigationTitle("Setup")
        }
    }
}

struct SignedInView: View {
    let session: AppleSession
    let signOut: () -> Void

    var body: some View {
        NavigationView {
            VStack(spacing: 18) {
                Image(systemName: "checkmark.seal.fill")
                    .font(.system(size: 54))
                    .foregroundStyle(.green)
                Text("Signed in")
                    .font(.largeTitle.bold())
                Text(session.appleID)
                    .foregroundStyle(.secondary)
                HStack {
                    Text("DSID")
                    Spacer()
                    Text(session.dsid)
                        .lineLimit(1)
                        .textSelection(.enabled)
                }
                .font(.footnote.monospaced())
                Button("Sign out", role: .destructive, action: signOut)
                    .padding(.top, 12)
            }
            .padding(24)
            .navigationTitle("Yupsette")
        }
    }
}

private struct ErrorBanner: View {
    let message: String

    var body: some View {
        Text(message)
            .font(.footnote)
            .foregroundStyle(.red)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private extension View {
    func loginField() -> some View {
        padding(14)
            .background(Color.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 14))
    }
}

private struct PrimaryLoginButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .fontWeight(.semibold)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 15)
            .background(Color.cyan, in: RoundedRectangle(cornerRadius: 14))
            .foregroundStyle(.black)
            .opacity(configuration.isPressed ? 0.75 : 1)
    }
}
