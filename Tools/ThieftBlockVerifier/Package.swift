// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ThieftBlockVerifier",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "tb-verify", targets: ["tb-verify"])
    ],
    targets: [
        .executableTarget(
            name: "tb-verify",
            path: "Sources/tb-verify"
        )
    ]
)
