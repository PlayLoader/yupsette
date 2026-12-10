import Foundation

public enum SessionExpiredDetector {
    private static let resultCodes: Set<Int> = [-20101, -22406, -22407, 1100]
    private static let messageMarkers = [
        "session has expired", "session expired", "you must sign in",
        "please sign in", "sign in again", "authentication required",
        "gsa token", "invalid session", "not authenticated", "session is invalid"
    ]

    public static func isExpired(httpStatus: Int, resultCode: Int?, userMessage: String?) -> Bool {
        if httpStatus == 401 || httpStatus == 403 { return true }
        if let resultCode, resultCodes.contains(resultCode) { return true }
        let message = userMessage?.lowercased() ?? ""
        return messageMarkers.contains(where: message.contains)
    }
}
