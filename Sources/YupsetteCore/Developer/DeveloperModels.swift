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

    public init(id: String?, bundleIdentifier: String, name: String) {
        self.id = id
        self.bundleIdentifier = bundleIdentifier
        self.name = name
    }
}

public struct RegisteredDevice: Sendable, Equatable, Identifiable {
    public var id: String { udid }
    public let udid: String
    public let name: String

    public init(udid: String, name: String) {
        self.udid = udid
        self.name = name
    }
}

public struct DevelopmentCertificate: Sendable, Equatable, Identifiable {
    public let id: String
    public let name: String?
    public let serialNumber: String?
    public let expirationDate: Date?
    public let status: String?
    public let certificateDER: Data?

    public init(
        id: String,
        name: String? = nil,
        serialNumber: String? = nil,
        expirationDate: Date? = nil,
        status: String? = nil,
        certificateDER: Data? = nil
    ) {
        self.id = id
        self.name = name
        self.serialNumber = serialNumber
        self.expirationDate = expirationDate
        self.status = status
        self.certificateDER = certificateDER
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
