// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "YupsetteCore",
    platforms: [
        .iOS(.v15),
        .macOS(.v13)
    ],
    products: [
        .library(name: "YupsetteCore", targets: ["YupsetteCore"])
    ],
    dependencies: [
        .package(url: "https://github.com/attaswift/BigInt.git", from: "5.4.0")
    ],
    targets: [
        .target(
            name: "YupsetteCore",
            dependencies: [.product(name: "BigInt", package: "BigInt")]
        ),
        .testTarget(
            name: "YupsetteCoreTests",
            dependencies: ["YupsetteCore"]
        )
    ]
)
