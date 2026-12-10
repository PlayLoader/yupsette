import SwiftUI

@main
struct YupsetteLoginApp: App {
    @StateObject private var model = LoginViewModel()

    var body: some Scene {
        WindowGroup {
            LoginView(model: model)
            .preferredColorScheme(.dark)
        }
    }
}
