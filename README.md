# Yupsette Core

Swift package for Yupsette's Apple ID auth and Developer Services port, based on [Fortiva](https://github.com/lekhanh9/fortiva).

The auth side has SRP, GSA response handling, Xcode app tokens, trusted-device/SMS challenges, and Keychain session storage. Developer Services has its models and plist transport; the team, App ID, device, and certificate calls are still TODO.

GitHub Actions builds the package on macOS. That checks compilation only; the Apple auth endpoints have not been exercised here.

Apps can connect a custom HTTPS anisette endpoint that returns a flat JSON object of string header values:

```swift
let anisette = try AnisetteBridge(
    endpoint: URL(string: "https://anisette.example/api")!,
    requestHeaders: ["Authorization": "Bearer <app-managed-token>"]
)
let headers = try await anisette.fetchHeaders()
```

The bridge requires `X-Apple-I-MD-M`, limits the response size, and keeps normal TLS checks enabled. Apps can also provide their own `AnisetteProvider`.

### Anisette v3 servers

For SideStore-compatible v3 servers, use `RemoteAnisetteV3Provider`. It provisions a client identity and stores the state in the app's Keychain. Its `server` value is the v3 server base URL (not a flat JSON header endpoint):

```swift
let anisette = try RemoteAnisetteV3Provider(
    server: URL(string: "https://ani.sidestore.io")!,
    stateStore: KeychainAnisetteV3StateStore()
)
```

The provider requires the v3 `get_headers` response to contain nonempty `X-Apple-I-MD-M` and `X-Apple-I-MD` values. It returns an error if either is missing; it does not fabricate or bypass those headers. The SwiftUI login app has a provider picker for the flat JSON endpoint and Anisette v3 modes.

## Keep in mind

- Sessions use device-only Keychain storage. Raw passwords and developer secrets should stay out of disk and logs.
- Apple and Anisette requests use URLSession's normal TLS checks.
- SRP uses BigInt for modular arithmetic. Its exponentiation isn't constant-time, so this still needs a hardened implementation before production use.
- A pending 2FA challenge keeps the password in memory so SRP can run again after code verification. Swift may copy `Data`, so clearing the local buffer can't promise full memory zeroization.

BigInt is MIT licensed and handles the large integers. Auth protocol details come from Fortiva.

Fortiva is licensed under GPL-3.0-or-later. See [NOTICE](NOTICE) and [LICENSE](LICENSE) for attribution and license terms that apply to this port.

## SwiftUI login app

`YupsetteLogin/YupsetteLogin.xcodeproj` contains a minimal black iOS login app that uses this package for Apple ID sign-in, trusted-device/SMS verification, and Keychain-backed sessions. Choose **JSON endpoint** for a flat JSON header endpoint or **Anisette v3** for a SideStore-compatible v3 server, enter its HTTPS URL, and tap **Save Anisette Provider**. The provider choice and URL are stored in app preferences. A build can also provide the `AnisetteEndpoint` Info.plist setting as the initial URL.

Build it in Xcode with the `YupsetteLogin` scheme, or run `xcodebuild -project YupsetteLogin/YupsetteLogin.xcodeproj -scheme YupsetteLogin -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build` on macOS.
