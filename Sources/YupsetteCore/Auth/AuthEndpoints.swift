import Foundation

public enum AuthEndpoints {
    public static let grandSlam = URL(string: "https://gsa.apple.com/grandslam/GsService2")!
    public static let grandSlamValidate = URL(string: "https://gsa.apple.com/grandslam/GsService2/validate")!
    public static let trustedDeviceVerification = URL(string: "https://gsa.apple.com/auth/verify/trusteddevice")!
    public static let phoneVerification = URL(string: "https://gsa.apple.com/auth/verify/phone")!
    public static let phoneCodeVerification = URL(string: "https://gsa.apple.com/auth/verify/phone/securitycode")!
}
