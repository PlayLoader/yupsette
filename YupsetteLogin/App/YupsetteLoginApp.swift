import SwiftUI

@main
struct YupsetteLoginApp: App {
    @StateObject private var model = LoginViewModel()

    var body: some Scene {
        WindowGroup {
            Group {
                if model.needsConfiguration {
                    AnisetteSetupView(model: model)
                } else if let session = model.session {
                    SignedInView(session: session) {
                        Task { await model.signOut() }
                    }
                } else {
                    LoginView(model: model)
                }
            }
            .preferredColorScheme(.dark)
        }
    }
}
