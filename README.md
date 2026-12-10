# Yupsette Core

Swift package for porting the Apple ID authentication and Developer Services core used by [Fortiva](https://github.com/lekhanh9/fortiva).

## Structure

```text
Sources/YupsetteCore/
├── Auth/
│   ├── AuthModels.swift              # Apple ID, session, SRP/2FA outcomes
│   ├── AuthProtocols.swift           # GSA, session, Anisette boundaries
│   ├── KeychainAppleSessionStore.swift # Device-only Keychain session storage
│   ├── AnisetteHeaders.swift         # metadata headers and in-memory cache
│   ├── RemoteAnisetteProvider.swift  # custom remote anisette bridge API
│   ├── GSATransport.swift            # GSA plist request/response transport
│   ├── SRP/
│   │   ├── SrpClient.swift            # SRP proof and session-key derivation
│   │   ├── SrpAuthenticationFlow.swift # GSA init/complete and Xcode token
│   │   └── FortivaPostSRPResponse.swift # SPD decryption and auth state
│   ├── TwoFactorTransport.swift       # Trusted-device and SMS requests
│   ├── FortivaAppleAuthService.swift  # SRP, 2FA, session and Keychain wiring
│   ├── SessionExpiredDetector.swift
│   ├── PropertyListValue.swift
│   └── AuthServiceStub.swift
├── Developer/
│   ├── DeveloperModels.swift         # teams, App IDs, devices, certificates
│   ├── DeveloperProtocols.swift
│   └── DeveloperServiceStub.swift
└── YupsetteCore.swift
```

The current port includes domain types, device-only Keychain session storage, session-expiry detection, Anisette header metadata/cache and remote bridge, GSA plist transport, SRP proof verification, encrypted post-SRP processing, Xcode app-token retrieval, trusted-device/SMS challenge handling, and a concrete auth service that saves sessions through `AppleSessionStore`. Developer Services has its request transport and models; the concrete team, App ID, device, and certificate operations are still stubbed. The protocol implementation is based on Fortiva; this package has not been compiled or exercised against Apple endpoints in this environment.

Apps can connect a custom HTTPS anisette endpoint that returns a flat JSON object of string header values:

```swift
let anisette = try AnisetteBridge(
    endpoint: URL(string: "https://anisette.example/api")!,
    requestHeaders: ["Authorization": "Bearer <app-managed-token>"]
)
let headers = try await anisette.fetchHeaders()
```

The bridge requires `X-Apple-I-MD-M`, limits the response size, and uses URLSession's standard TLS checks. Apps can also inject any custom `AnisetteProvider` implementation.

Security notes:

- Store Apple session tokens in Keychain with device-only accessibility, not `UserDefaults`.
- Never persist or log raw passwords or developer credential secrets.
- Use normal URLSession TLS validation for Apple and Anisette requests.
- Keep Anisette response caching in memory and make its provider configurable.
- SRP currently uses a general-purpose arbitrary-precision Swift dependency; its modular exponentiation is not constant-time, so review/replace that arithmetic before treating this port as production hardened.
- Pending 2FA challenges retain the password in process memory so the Fortiva flow can repeat SRP after verification. The implementation drops and overwrites its local `Data` buffer on completion/sign-out, but Swift copy-on-write means this is not a guarantee of physical zeroization.

SRP uses the MIT-licensed [BigInt package](https://github.com/attaswift/BigInt) for arbitrary-width arithmetic; all authentication protocol inputs, formulas, and variants in this port are derived from Fortiva.

Fortiva is licensed under GPL-3.0-or-later. See [NOTICE](NOTICE) and [LICENSE](LICENSE) for attribution and license terms that apply to this port.
