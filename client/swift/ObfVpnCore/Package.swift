// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ObfVpnCore",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
    ],
    products: [
        .library(name: "ObfVpnCore", targets: ["ObfVpnCore"]),
        .executable(name: "obfvpn-cli", targets: ["obfvpn-cli"]),
    ],
    targets: [
        .target(name: "ObfVpnCore"),
        .executableTarget(
            name: "obfvpn-cli",
            dependencies: ["ObfVpnCore"]
        ),
    ]
)
