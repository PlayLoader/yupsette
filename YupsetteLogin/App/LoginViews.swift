import SwiftUI
import UIKit
import UniformTypeIdentifiers
import YupsetteCore

struct LoginView: View {
    @ObservedObject var model: LoginViewModel
    @State private var appleID = ""
    @State private var password = ""

    var body: some View {
        ScrollView {
        VStack(spacing: 14) {
            Spacer()
            Picker("Anisette provider", selection: $model.anisetteProviderKind) {
                ForEach(AnisetteProviderKind.allCases) { kind in
                    Text(kind.title).tag(kind)
                }
            }
            .pickerStyle(.segmented)
            .disabled(model.isBusy)

            TextField(
                model.anisetteProviderKind == .anisetteV3 ? "Anisette v3 server URL (HTTPS)" : "Anisette JSON URL (HTTPS)",
                text: $model.anisetteEndpoint
            )
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .textContentType(.URL)
                .loginField()
                .onSubmit { model.saveAnisetteEndpoint() }

            Text(model.anisetteProviderKind == .anisetteV3
                 ? "Anisette v3 provisions a client identity and stores it in this app’s Keychain."
                 : "The JSON endpoint must return Anisette headers as string values.")
                .font(.caption)
                .foregroundStyle(.white.opacity(0.55))
                .frame(maxWidth: .infinity, alignment: .leading)

            Button("Save Anisette Provider") {
                model.saveAnisetteEndpoint()
            }
            .font(.footnote.weight(.semibold))
            .foregroundStyle(.white)
            .frame(maxWidth: .infinity, alignment: .trailing)
            .disabled(model.isBusy)

            if let endpointStatus = model.endpointStatus {
                Text(endpointStatus)
                    .font(.footnote)
                    .foregroundStyle(.green)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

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

            if let error = model.errorMessage {
                Text(error)
                    .font(.footnote)
                    .foregroundStyle(.red)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            if let success = model.successMessage {
                Label(success, systemImage: "checkmark.circle.fill")
                    .font(.footnote)
                    .foregroundStyle(.green)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            if let details = model.diagnosticDetails {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Diagnostics")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.white.opacity(0.75))
                    Text(details)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.7))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Button("Copy diagnostics") {
                        UIPasteboard.general.string = details
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
            }

            LiveLogPanel(model: model)

            if model.session != nil {
                DeveloperIDsPanel(model: model)
            }

            Button {
                model.signIn(appleID: appleID, password: password)
            } label: {
                HStack {
                    if model.isBusy { ProgressView().tint(.black) }
                    Text("Login")
                        .font(.body.weight(.semibold))
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 14)
                .foregroundStyle(.black)
                .background(.white, in: RoundedRectangle(cornerRadius: 10))
            }
            .disabled(model.isBusy || appleID.isEmpty || password.isEmpty)
            Spacer()
        }
        .padding(.vertical, 20)
        }
        .padding(.horizontal, 28)
        .background(Color.black.ignoresSafeArea())
        .preferredColorScheme(.dark)
        .sheet(item: Binding<ChallengeSheet?>(
            get: { model.challenge.map { ChallengeSheet(challenge: $0) } },
            set: { item in
                if item == nil, model.challenge != nil { model.cancelChallenge() }
            }
        )) { item in
            TwoFactorView(model: model)
        }
        .onChange(of: model.challenge?.id) { challengeID in
            if challengeID != nil { password = "" }
        }
        .onChange(of: model.session?.dsid) { dsid in
            if dsid != nil {
                appleID = ""
                password = ""
            }
        }
    }
}

private struct DeveloperIDsPanel: View {
    @ObservedObject var model: LoginViewModel
    @State private var showingExporter = false
    @State private var exportData = Data()
    @State private var exportFilename = "developer-artifact"

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Developer IDs")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white.opacity(0.8))
                Spacer()
                Button("Refresh") {
                    Task { await model.refreshDeveloperData() }
                }
                .font(.caption.weight(.semibold))
                .disabled(model.isBusy)
            }

            if let status = model.developerStatus {
                Text(status)
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.65))
                    .textSelection(.enabled)
            }

            if !model.developerTeams.isEmpty {
                Text("Teams")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white.opacity(0.7))
                ForEach(model.developerTeams) { team in
                    Button {
                        Task { await model.selectDeveloperTeam(team.id) }
                    } label: {
                        HStack(alignment: .top) {
                            Image(systemName: model.selectedTeamID == team.id ? "largecircle.fill.circle" : "circle")
                            VStack(alignment: .leading, spacing: 3) {
                                Text(team.name)
                                Text(team.id)
                                    .font(.system(size: 11, design: .monospaced))
                                    .textSelection(.enabled)
                            }
                            Spacer(minLength: 0)
                        }
                        .font(.caption)
                        .foregroundStyle(.white)
                    }
                    .buttonStyle(.plain)
                    .disabled(model.isBusy)
                }

                Text("App IDs (\(model.developerAppIDs.count))")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white.opacity(0.7))
                    .padding(.top, 4)
                if model.developerAppIDs.isEmpty {
                    Text("No App IDs found for this team.")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.55))
                } else {
                    ForEach(Array(model.developerAppIDs.enumerated()), id: \.offset) { entry in
                        let app = entry.element
                        VStack(alignment: .leading, spacing: 3) {
                            Text(app.name)
                                .font(.caption)
                                .foregroundStyle(.white)
                            Text(app.bundleIdentifier)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.white.opacity(0.72))
                                .textSelection(.enabled)
                            if let id = app.id {
                                Text("ID: \(id)")
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(.white.opacity(0.5))
                                    .textSelection(.enabled)
                            }
                            Button("Download mobileprovision") {
                                Task { await model.downloadProvisioningProfile(for: app) }
                            }
                            .font(.caption.weight(.semibold))
                            .disabled(model.isBusy || app.id == nil)
                            if model.provisioningProfileAppName == app.bundleIdentifier,
                               let profile = model.provisioningProfile {
                                Button("Save mobileprovision to Files") {
                                    prepareExport(profile.encodedProfile, filename: "\(app.bundleIdentifier).mobileprovision")
                                }
                                .font(.caption)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.vertical, 4)
                    }
                }

                Divider().overlay(Color.white.opacity(0.15))
                    .padding(.vertical, 4)
                Text("Development certificates")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white.opacity(0.7))
                HStack {
                    Button("Refresh") { Task { await model.refreshDevelopmentCertificates() } }
                        .disabled(model.isBusy)
                    Spacer()
                    Button(model.certificateBundle == nil ? "Request certificate" : "Request another certificate") {
                        Task { await model.requestDevelopmentCertificate() }
                    }
                    .disabled(model.isBusy || (model.certificateRequest != nil && model.certificateBundle == nil))
                }
                .font(.caption.weight(.semibold))

                if let request = model.certificateRequest {
                    Text("Request: \(request.certificateID)")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.65))
                        .textSelection(.enabled)
                    Button("Fetch requested certificate") {
                        Task { await model.fetchDevelopmentCertificate() }
                    }
                    .font(.caption.weight(.semibold))
                    .disabled(model.isBusy)
                }

                if let bundle = model.certificateBundle {
                    Text("Certificate \(bundle.certificate.id) · \(bundle.certificate.certificateDER?.count ?? 0) bytes")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.65))
                        .textSelection(.enabled)
                    HStack {
                        if let certificateDER = bundle.certificate.certificateDER {
                            Button("Save .cer") {
                                prepareExport(certificateDER, filename: "apple-development.cer")
                            }
                        }
                        Button("Save private key") {
                            prepareExport(bundle.privateKeyDER, filename: "apple-development-private-key.der")
                        }
                    }
                    .font(.caption)
                }

                ForEach(model.developerCertificates) { certificate in
                    VStack(alignment: .leading, spacing: 3) {
                        Text(certificate.name ?? certificate.id)
                            .font(.caption)
                            .foregroundStyle(.white)
                        Text("\(certificate.status ?? "Unknown status") · \(certificate.serialNumber ?? "No serial")")
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.white.opacity(0.55))
                        if let data = certificate.certificateDER {
                            Button("Save certificate .cer") {
                                prepareExport(data, filename: "development-\(certificate.id).cer")
                            }
                            .font(.caption)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 3)
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
        .fileExporter(
            isPresented: $showingExporter,
            document: DeveloperArtifactDocument(data: exportData),
            contentType: .data,
            defaultFilename: exportFilename
        ) { _ in }
    }

    private func prepareExport(_ data: Data, filename: String) {
        exportData = data
        exportFilename = filename
        showingExporter = true
    }
}

private struct DeveloperArtifactDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.data] }
    let data: Data

    init(data: Data) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

private struct LiveLogPanel: View {
    @ObservedObject var model: LoginViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Live debug log")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white.opacity(0.75))
                Spacer()
                Button("Copy") {
                    UIPasteboard.general.string = model.liveLogText
                }
                .disabled(model.liveLogs.isEmpty)
                Button("Clear") { model.clearLiveLogs() }
                    .disabled(model.liveLogs.isEmpty)
            }
            .font(.caption)
            .foregroundStyle(.white)

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 4) {
                        ForEach(model.liveLogs.indices, id: \.self) { index in
                            Text(model.liveLogs[index])
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.white.opacity(0.78))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .id(index)
                        }
                        if model.liveLogs.isEmpty {
                            Text("Authentication progress will appear here.")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.white.opacity(0.45))
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
                .onChange(of: model.liveLogs.count) { count in
                    if count > 0 { proxy.scrollTo(count - 1, anchor: .bottom) }
                }
            }
            .frame(height: 105)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
    }
}

private struct ChallengeSheet: Identifiable, Equatable {
    let challenge: AuthChallenge
    var id: String { challenge.id }
}

private struct TwoFactorView: View {
    @ObservedObject var model: LoginViewModel
    @State private var code = ""

    var body: some View {
        VStack(spacing: 14) {
            Text("2FA")
                .font(.headline)
            if let challenge = model.challenge {
                Text(challenge.method == .sms
                     ? "Enter the code sent to \(challenge.maskedDestination ?? "your trusted phone")."
                     : "Approve the sign-in on a trusted Apple device, then enter its code here.")
                    .font(.footnote)
                    .foregroundStyle(.white.opacity(0.75))
                    .multilineTextAlignment(.center)

                Button(challenge.method == .sms ? "Resend SMS code" : "Send code by SMS instead") {
                    if challenge.method == .sms {
                        model.resendTwoFactorCode()
                    } else {
                        model.switchTwoFactorToSMS()
                    }
                }
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.white)
                .disabled(model.isBusy)
            }

            TextField("Verification code", text: $code)
                .keyboardType(.numberPad)
                .textContentType(.oneTimeCode)
                .multilineTextAlignment(.center)
                .loginField()
                .onChange(of: code) { value in
                    code = String(value.filter { $0 >= "0" && $0 <= "9" }.prefix(6))
                }
            if code.count != 6 {
                Text("Enter all 6 digits to enable Verify.")
                    .font(.footnote)
                    .foregroundStyle(.white.opacity(0.6))
            }
            if let error = model.errorMessage {
                Text(error)
                    .font(.footnote)
                    .foregroundStyle(.red)
            }
            LiveLogPanel(model: model)

            Button("Verify") { model.verify(code: code) }
                .font(.body.weight(.semibold))
                .frame(maxWidth: .infinity)
                .padding(.vertical, 14)
                .foregroundStyle(.black)
                .background(.white, in: RoundedRectangle(cornerRadius: 10))
                .disabled(model.isBusy || code.count != 6)
        }
        .padding(24)
        .background(Color.black.ignoresSafeArea())
        .preferredColorScheme(.dark)
    }
}

private extension View {
    func loginField() -> some View {
        padding(14)
            .foregroundStyle(.white)
            .background(Color.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
    }
}
