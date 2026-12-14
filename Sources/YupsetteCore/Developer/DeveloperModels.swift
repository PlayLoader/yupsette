import Foundation

public struct DeveloperTeam: Sendable, Equatable, Identifiable {
    public let id: String
    public let name: String
    public let type: String?

    public init(id: String, name: String, type: String? = nil) {
        self.id = id
        self.name = name
        self.type = type
    }
}

public struct DeveloperAppID: Sendable, Equatable, Identifiable {
    public let id: String?
    public let bundleIdentifier: String
    public let name: String
    /// Capabilities as Apple reports them, keyed by feature ID.
    public let features: [String: PropertyListValue]

    public init(id: String?, bundleIdentifier: String, name: String, features: [String: PropertyListValue] = [:]) {
        self.id = id
        self.bundleIdentifier = bundleIdentifier
        self.name = name
        self.features = features
    }

    public var appGroupsEnabled: Bool {
        switch features[DeveloperFeature.appGroups] {
        case .boolean(let value): value
        case .integer(let value): value != 0
        default: false
        }
    }
}

public enum DeveloperFeature {
    public static let appGroups = "APG3427HIY"
}

public struct DeveloperAppGroup: Sendable, Equatable, Identifiable {
    public let id: String
    public let identifier: String
    public let name: String

    public init(id: String, identifier: String, name: String) {
        self.id = id
        self.identifier = identifier
        self.name = name
    }
}

public struct RegisteredDevice: Sendable, Equatable, Identifiable {
    public var id: String { udid }
    public let udid: String
    public let name: String
    /// Apple's ID for the registration, when the response includes it.
    public let deviceID: String?

    public init(udid: String, name: String, deviceID: String? = nil) {
        self.udid = udid
        self.name = name
        self.deviceID = deviceID
    }
}

public struct DevelopmentCertificate: Sendable, Equatable, Identifiable {
    public let id: String
    public let name: String?
    public let serialNumber: String?
    public let expirationDate: Date?
    public let status: String?
    public let certificateDER: Data?
    /// The machine name sent with the CSR, which identifies the app or computer that requested it.
    public let machineName: String?
    public let machineID: String?

    public init(
        id: String,
        name: String? = nil,
        serialNumber: String? = nil,
        expirationDate: Date? = nil,
        status: String? = nil,
        certificateDER: Data? = nil,
        machineName: String? = nil,
        machineID: String? = nil
    ) {
        self.id = id
        self.name = name
        self.serialNumber = serialNumber
        self.expirationDate = expirationDate
        self.status = status
        self.certificateDER = certificateDER
        self.machineName = machineName
        self.machineID = machineID
    }
}

/// Local material and Apple request ID produced while requesting a development certificate.
/// Keep `privateKeyDER` in caller-managed secure storage and never write it to logs.
public struct DevelopmentCertificateRequest: Sendable, Equatable {
    public let certificateID: String
    public let teamID: String
    public let privateKeyDER: Data
    public let csrPEM: String
    public let machineID: String

    public init(certificateID: String, teamID: String, privateKeyDER: Data, csrPEM: String, machineID: String) {
        self.certificateID = certificateID
        self.teamID = teamID
        self.privateKeyDER = privateKeyDER
        self.csrPEM = csrPEM
        self.machineID = machineID
    }
}

public struct DevelopmentCertificateBundle: Sendable, Equatable {
    public let certificate: DevelopmentCertificate
    public let privateKeyDER: Data

    public init(certificate: DevelopmentCertificate, privateKeyDER: Data) {
        self.certificate = certificate
        self.privateKeyDER = privateKeyDER
    }
}

public struct TeamProvisioningProfile: Sendable, Equatable {
    public let encodedProfile: Data

    public init(encodedProfile: Data) {
        self.encodedProfile = encodedProfile
    }
}

public struct DeveloperAPIError: Error, Sendable, Equatable {
    public let resultCode: Int?
    public let userMessage: String

    public init(resultCode: Int?, userMessage: String) {
        self.resultCode = resultCode
        self.userMessage = userMessage
    }
}
