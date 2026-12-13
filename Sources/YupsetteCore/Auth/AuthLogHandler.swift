/// Receives safe, human-readable authentication progress events.
/// Callers must never include credentials, codes, tokens, proofs, or header values.
public struct AuthLogHandler: Sendable {
    private let handler: @Sendable (String) -> Void

    public init(_ handler: @escaping @Sendable (String) -> Void) {
        self.handler = handler
    }

    public func record(_ message: String) {
        handler(message)
    }
}
