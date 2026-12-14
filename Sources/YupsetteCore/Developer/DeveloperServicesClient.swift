import Foundation
import Security

/// Reads Apple Developer teams and App IDs, and manages development signing material.
public actor DeveloperServicesClient {
    let transport: DeveloperServicesTransport

    public init(
        session: AppleSession,
        anisetteProvider: any AnisetteProvider,
        configuration: DeveloperAPIConfiguration = .init(),
        urlSession: URLSession = .shared,
        logHandler: AuthLogHandler? = nil
    ) {
        transport = DeveloperServicesTransport(
            session: session,
            anisetteProvider: anisetteProvider,
            configuration: configuration,
            urlSession: urlSession,
            logHandler: logHandler
        )
    }

    public func listTeams() async throws -> [DeveloperTeam] {
        let response = try await transport.requestPlist(action: "listTeams.action")
        return try records(in: response, key: "teams").compactMap { item in
            guard let id = item.string("teamId"), let name = item.string("name") else { return nil }
            return DeveloperTeam(id: id, name: name, type: item.string("type"))
        }
    }

    public func listAppIDs(teamID: String) async throws -> [DeveloperAppID] {
        let pageSize = 500
        var page = 1
        var appIDs: [DeveloperAppID] = []
        while true {
            let response = try await transport.requestPlist(
                action: "ios/listAppIds.action",
                parameters: [
                    "pageNumber": .integer(Int64(page)),
                    "pageSize": .integer(Int64(pageSize)),
                    "sort": .string("name=asc")
                ],
                requiresTeam: true,
                teamID: teamID
            )
            let records = try records(in: response, key: "appIds")
            appIDs += records.compactMap { item in
                guard let identifier = item.string("identifier"), let name = item.string("name") else { return nil }
                return DeveloperAppID(record: item, identifier: identifier, name: name)
            }
            guard records.count == pageSize else { break }
            page += 1
        }
        return appIDs
    }

    public func listDevelopmentCertificates(teamID: String) async throws -> [DevelopmentCertificate] {
        let response = try await transport.requestPlist(
            action: "ios/listAllDevelopmentCerts.action",
            requiresTeam: true,
            teamID: teamID
        )
        guard case .array(let values)? = response["certificates"] else {
            return []
        }
        return values.compactMap { value in
            guard case .dictionary(let item) = value,
                  let id = item.string("certificateId") ?? item.string("certRequestId") else { return nil }
            return DevelopmentCertificate(
                id: id,
                name: item.string("name"),
                serialNumber: item.string("serialNumber"),
                expirationDate: item.date("expirationDate"),
                status: item.string("status"),
                certificateDER: item.data("certContent"),
                machineName: item.string("machineName"),
                machineID: item.string("machineId")
            )
        }
    }

    /// Creates a local RSA key and CSR, then submits the request to Apple.
    /// Save the returned private key securely before attempting to fetch the issued certificate.
    public func submitDevelopmentCertificateRequest(
        teamID: String,
        machineName: String
    ) async throws -> DevelopmentCertificateRequest {
        let keyPair = try Self.makeRSAKeyPair()
        let csrPEM = try Self.makeCSR(privateKey: keyPair.privateKey, publicKey: keyPair.publicKey, commonName: machineName)
        guard let privateKeyDER = SecKeyCopyExternalRepresentation(keyPair.privateKey, nil) as Data? else {
            throw DeveloperCoreError.malformedResponse("Could not export RSA private key")
        }
        let machineID = UUID().uuidString.uppercased()
        let response = try await transport.requestPlist(
            action: "ios/submitDevelopmentCSR.action",
            parameters: [
                "csrContent": .string(csrPEM),
                "machineId": .string(machineID),
                "machineName": .string(machineName),
                "teamId": .string(teamID)
            ],
            requiresTeam: true,
            teamID: teamID
        )
        guard case .dictionary(let certRequest)? = response["certRequest"],
              let certificateID = certRequest.string("certificateId") ?? certRequest.string("certRequestId") else {
            let responseKeys = response.keys.sorted().joined(separator: ", ")
            throw DeveloperCoreError.malformedResponse("CSR was accepted without a certificate request ID; keys: \(responseKeys)")
        }

        return DevelopmentCertificateRequest(
            certificateID: certificateID,
            teamID: teamID,
            privateKeyDER: privateKeyDER,
            csrPEM: csrPEM,
            machineID: machineID
        )
    }

    /// Fetches the certificate matching a submitted CSR without guessing if Apple returns stale data.
    public func fetchDevelopmentCertificate(
        for request: DevelopmentCertificateRequest
    ) async throws -> DevelopmentCertificateBundle {
        let certificates = try await listDevelopmentCertificates(teamID: request.teamID)
        guard let certificate = certificates.first(where: {
            $0.id == request.certificateID && $0.certificateDER != nil
        }) else {
            throw DeveloperCoreError.malformedResponse(
                "Certificate \(request.certificateID) is not available yet; retry this request later"
            )
        }
        return DevelopmentCertificateBundle(certificate: certificate, privateKeyDER: request.privateKeyDER)
    }

    /// Revokes a development certificate. Apps signed with it stop launching, so only revoke
    /// certificates your app created or that the user chose.
    public func revokeDevelopmentCertificate(_ certificate: DevelopmentCertificate, teamID: String) async throws {
        guard let serialNumber = certificate.serialNumber, !serialNumber.isEmpty else {
            throw DeveloperCoreError.malformedResponse("Certificate \(certificate.id) has no serial number")
        }
        _ = try await transport.requestPlist(
            action: "ios/revokeDevelopmentCert.action",
            parameters: ["serialNumber": .string(serialNumber)],
            requiresTeam: true,
            teamID: teamID
        )
    }

    public func downloadProvisioningProfile(
        appID: DeveloperAppID,
        teamID: String
    ) async throws -> TeamProvisioningProfile {
        guard let appIDID = appID.id, !appIDID.isEmpty else {
            throw DeveloperCoreError.malformedResponse("App ID \(appID.bundleIdentifier) has no Apple appIdId")
        }
        let response = try await transport.requestPlist(
            action: "ios/downloadTeamProvisioningProfile.action",
            parameters: ["appIdId": .string(appIDID)],
            requiresTeam: true,
            teamID: teamID
        )
        guard case .dictionary(let profile)? = response["provisioningProfile"],
              let data = profile.data("encodedProfile") ?? profile.data("content") ?? profile.data("profileContent") else {
            throw DeveloperCoreError.malformedResponse("Response did not contain provisioningProfile.encodedProfile")
        }
        return TeamProvisioningProfile(encodedProfile: data)
    }

    private static func makeRSAKeyPair() throws -> (privateKey: SecKey, publicKey: SecKey) {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
            kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: false]
        ]
        var error: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
              let publicKey = SecKeyCopyPublicKey(privateKey) else {
            if let error = error?.takeRetainedValue() { throw error }
            throw DeveloperCoreError.malformedResponse("Could not create RSA key pair")
        }
        return (privateKey, publicKey)
    }

    private static func makeCSR(privateKey: SecKey, publicKey: SecKey, commonName: String) throws -> String {
        guard let publicKeyDER = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
            throw DeveloperCoreError.malformedResponse("Could not export RSA public key")
        }
        let subject = derSequence([
            derSet([derSequence([derOID([0x55, 0x04, 0x06]), derValue(0x13, Data("US".utf8))])]),
            derSet([derSequence([derOID([0x55, 0x04, 0x08]), derValue(0x0C, Data("STATE".utf8))])]),
            derSet([derSequence([derOID([0x55, 0x04, 0x07]), derValue(0x0C, Data("LOCAL".utf8))])]),
            derSet([derSequence([derOID([0x55, 0x04, 0x0A]), derValue(0x0C, Data("ORGNIZATION".utf8))])]),
            derSet([derSequence([derOID([0x55, 0x04, 0x03]), derValue(0x0C, Data(commonName.utf8))])])
        ])
        let rsaEncryptionOID = derOID([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])
        let subjectPublicKeyInfo = derSequence([
            derSequence([rsaEncryptionOID, derValue(0x05, Data())]),
            derValue(0x03, Data([0]) + publicKeyDER)
        ])
        let requestInfo = derSequence([
            derValue(0x02, Data([0])),
            subject,
            subjectPublicKeyInfo,
            derValue(0xA0, Data())
        ])
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(privateKey, .rsaSignatureMessagePKCS1v15SHA256, requestInfo as CFData, &error) as Data? else {
            if let error = error?.takeRetainedValue() { throw error }
            throw DeveloperCoreError.malformedResponse("Could not sign certificate request")
        }
        let algorithm = derSequence([
            derOID([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]),
            derValue(0x05, Data())
        ])
        let csr = derSequence([requestInfo, algorithm, derValue(0x03, Data([0]) + signature)])
        let base64 = csr.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN CERTIFICATE REQUEST-----\n\(base64)-----END CERTIFICATE REQUEST-----\n"
    }

    private static func derSequence(_ values: [Data]) -> Data { derValue(0x30, values.reduce(into: Data(), { $0.append($1) })) }
    private static func derSet(_ values: [Data]) -> Data { derValue(0x31, values.reduce(into: Data(), { $0.append($1) })) }
    private static func derOID(_ bytes: [UInt8]) -> Data { derValue(0x06, Data(bytes)) }

    private static func derValue(_ tag: UInt8, _ content: Data) -> Data {
        var result = Data([tag])
        let length = content.count
        if length < 0x80 {
            result.append(UInt8(length))
        } else {
            var bytes: [UInt8] = []
            var value = length
            while value > 0 {
                bytes.insert(UInt8(value & 0xFF), at: 0)
                value >>= 8
            }
            result.append(0x80 | UInt8(bytes.count))
            result.append(contentsOf: bytes)
        }
        result.append(content)
        return result
    }

    func records(
        in response: [String: PropertyListValue],
        key: String
    ) throws -> [[String: PropertyListValue]] {
        guard case .array(let values)? = response[key] else {
            let responseKeys = response.keys.sorted().joined(separator: ", ")
            throw DeveloperCoreError.malformedResponse(
                "expected \(key); received keys: \(responseKeys.isEmpty ? "none" : responseKeys)"
            )
        }
        return values.compactMap { value in
            guard case .dictionary(let record) = value else { return nil }
            return record
        }
    }
}

extension Dictionary where Key == String, Value == PropertyListValue {
    func string(_ key: String) -> String? {
        guard case .string(let value) = self[key] else { return nil }
        return value
    }

    func data(_ key: String) -> Data? {
        guard case .data(let value) = self[key] else { return nil }
        return value
    }

    func boolean(_ key: String) -> Bool? {
        switch self[key] {
        case .boolean(let value): value
        case .integer(let value): value != 0
        case .string(let value): ["true", "yes", "1"].contains(value.lowercased())
        default: nil
        }
    }

    func dictionary(_ key: String) -> [String: PropertyListValue]? {
        guard case .dictionary(let value) = self[key] else { return nil }
        return value
    }

    func date(_ key: String) -> Date? {
        switch self[key] {
        case .date(let value): value
        case .string(let value): ISO8601DateFormatter().date(from: value)
        default: nil
        }
    }
}
