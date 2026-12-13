# Yupsette Core

Swift package for Yupsette's Apple ID authentication and Apple Developer Services APIs, based on [Fortiva](https://github.com/lekhanh9/fortiva).

The auth side includes SRP, GSA response handling, Xcode app tokens, trusted-device/SMS challenges, and Keychain session storage. The Developer Services client can list teams and App IDs, list and request development certificates, fetch an issued certificate, and download a team provisioning profile. Team IDs and App IDs are read from Apple; this package does not create either one. Device registration and other Developer Services operations are not implemented yet.

The package supports iOS 15 and macOS 13 or later. GitHub Actions resolves dependencies, runs the package tests, and builds the release configuration on macOS. CI does not make live requests to Apple authentication or Developer Services endpoints.

Apps can connect a custom HTTPS anisette endpoint that returns a flat JSON object of string header values:

```swift
let anisette = try AnisetteBridge(
    endpoint: URL(string: "https://anisette.example/api")!,
    requestHeaders: ["Authorization": "Bearer <app-managed-token>"]
)
let headers = try await anisette.fetchHeaders()
```

The bridge requires `X-Apple-I-MD-M`, limits the response size, and keeps normal TLS checks enabled. Apps can also provide their own `AnisetteProvider`.

### Anisette v3

`RemoteAnisetteV3Provider` talks to SideStore v3 servers (anisette-v3-server, omnisette-server). Instead of sharing the server's identity, it provisions one for this client on first use and keeps it in the state store:

```swift
let anisette = try RemoteAnisetteV3Provider(
    server: URL(string: "https://ani.sidestore.io")!,
    stateStore: KeychainAnisetteV3StateStore()
)
let headers = try await anisette.fetch()
```

The stored identity also works with other v3 servers, so an app can switch servers without provisioning again. `reset()` forgets it.

## Developer Services API

Pass an authenticated `AppleSession` and an anisette provider to `DeveloperServicesClient`. Select a team returned by Apple, then use the App ID returned by `listAppIDs` to download its provisioning profile:

```swift
let developer = DeveloperServicesClient(
    session: session,
    anisetteProvider: anisetteProvider
)

let teams = try await developer.listTeams()
let team = teams[0]
let appIDs = try await developer.listAppIDs(teamID: team.id)
let profile = try await developer.downloadProvisioningProfile(
    appID: appIDs[0],
    teamID: team.id
)
```

To request a development certificate, the client creates an RSA key pair and CSR locally and submits the CSR to Apple. Keep the returned private key in secure, caller-managed storage; it is not persisted by the library. Once Apple has issued the certificate, fetch it using the same request value:

```swift
let request = try await developer.submitDevelopmentCertificateRequest(
    teamID: team.id,
    machineName: "My Development Device"
)
// Securely persist request.privateKeyDER before discarding the request.
let certificate = try await developer.fetchDevelopmentCertificate(for: request)
```

Certificate requests and profile downloads require a valid Apple Developer session and the relevant team/App ID access. The library returns certificate and profile data; the calling app owns secure storage and any later use of those files.

## Keep in mind

- Sessions use device-only Keychain storage. Raw passwords and developer secrets should stay out of disk and logs.
- Treat `DevelopmentCertificateRequest.privateKeyDER` and `DevelopmentCertificateBundle.privateKeyDER` as secrets. The library does not save or log private keys.
- Apple and Anisette requests use URLSession's normal TLS checks.
- SRP uses BigInt for modular arithmetic. Its exponentiation isn't constant-time, so this still needs a hardened implementation before production use.
- A pending 2FA challenge keeps the password in memory so SRP can run again after code verification. Swift may copy `Data`, so clearing the local buffer can't promise full memory zeroization.

BigInt is MIT licensed and handles the large integers. Auth protocol details come from Fortiva.

Fortiva is licensed under GPL-3.0-or-later. See [NOTICE](NOTICE) and [LICENSE](LICENSE) for attribution and license terms that apply to this port.
