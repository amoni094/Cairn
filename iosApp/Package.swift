// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "PrivacyMesh",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "PrivacyMeshCore", targets: ["PrivacyMeshCore"]),
        .library(name: "PrivacyMeshTunnel", targets: ["PrivacyMeshTunnel"]),
    ],
    targets: [
        .target(
            name: "PrivacyMeshCore",
            path: "Sources/PrivacyMeshCore",
            linkerSettings: [
                .linkedLibrary("sqlite3"),
            ]
        ),
        .target(
            name: "PrivacyMeshTunnel",
            dependencies: ["PrivacyMeshCore"],
            path: "Sources/PrivacyMeshTunnel",
            exclude: ["Info.plist"],
            linkerSettings: [
                .linkedFramework("NetworkExtension"),
                .linkedFramework("CoreBluetooth"),
                .linkedFramework("Network"),
                .linkedFramework("Security"),
            ]
        ),
        .testTarget(
            name: "PrivacyMeshCoreTests",
            dependencies: ["PrivacyMeshCore"],
            path: "Tests/PrivacyMeshCoreTests",
            linkerSettings: [
                .linkedLibrary("sqlite3"),
            ]
        ),
    ]
)
