// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Cairn",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "CairnCore", targets: ["CairnCore"]),
        .library(name: "CairnTunnel", targets: ["CairnTunnel"]),
    ],
    targets: [
        .target(
            name: "CairnCore",
            path: "Sources/CairnCore",
            linkerSettings: [
                .linkedLibrary("sqlite3"),
            ]
        ),
        .target(
            name: "CairnTunnel",
            dependencies: ["CairnCore"],
            path: "Sources/CairnTunnel",
            exclude: ["Info.plist"],
            linkerSettings: [
                .linkedFramework("NetworkExtension"),
                .linkedFramework("CoreBluetooth"),
                .linkedFramework("Network"),
                .linkedFramework("Security"),
            ]
        ),
        .testTarget(
            name: "CairnCoreTests",
            dependencies: ["CairnCore"],
            path: "Tests/CairnCoreTests",
            linkerSettings: [
                .linkedLibrary("sqlite3"),
            ]
        ),
    ]
)
