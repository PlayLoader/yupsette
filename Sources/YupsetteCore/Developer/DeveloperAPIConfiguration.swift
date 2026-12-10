import Foundation

public struct DeveloperAPIConfiguration: Sendable {
    public let plistBaseURL: URL
    public let jsonBaseURL: URL
    public let clientID: String
    public let protocolVersion: String
    public let xcodeVersion: String

    public init(
        plistBaseURL: URL = URL(string: "https://developerservices2.apple.com/services/QH65B2")!,
        jsonBaseURL: URL = URL(string: "https://developerservices2.apple.com/services/v1")!,
        clientID: String = "XABBG36SBA",
        protocolVersion: String = "QH65B2",
        xcodeVersion: String = "27.0 (27A5218g)"
    ) {
        self.plistBaseURL = plistBaseURL
        self.jsonBaseURL = jsonBaseURL
        self.clientID = clientID
        self.protocolVersion = protocolVersion
        self.xcodeVersion = xcodeVersion
    }
}
