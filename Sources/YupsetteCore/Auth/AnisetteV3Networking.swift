import Foundation

/// A text WebSocket used for the v3 provisioning session.
public protocol AnisetteV3Socket: Sendable {
    func send(_ text: String) async throws
    func receive() async throws -> String
    func close()
}

/// HTTP and WebSocket access for `RemoteAnisetteV3Provider`.
public protocol AnisetteV3Networking: Sendable {
    func data(for request: URLRequest) async throws -> (Data, URLResponse)
    func openSocket(_ url: URL) -> any AnisetteV3Socket
}

public struct URLSessionAnisetteV3Networking: AnisetteV3Networking {
    private let session: URLSession

    public init(session: URLSession = .shared) {
        self.session = session
    }

    public func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        try await session.data(for: request)
    }

    public func openSocket(_ url: URL) -> any AnisetteV3Socket {
        URLSessionAnisetteV3Socket(task: session.webSocketTask(with: url))
    }
}

private final class URLSessionAnisetteV3Socket: AnisetteV3Socket, @unchecked Sendable {
    private let task: URLSessionWebSocketTask

    init(task: URLSessionWebSocketTask) {
        self.task = task
        task.resume()
    }

    func send(_ text: String) async throws {
        try await task.send(.string(text))
    }

    func receive() async throws -> String {
        switch try await task.receive() {
        case .string(let text):
            return text
        case .data(let data):
            return String(decoding: data, as: UTF8.self)
        @unknown default:
            throw AnisetteV3Error.unexpectedMessage("unknown WebSocket message")
        }
    }

    func close() {
        task.cancel(with: .normalClosure, reason: nil)
    }
}
