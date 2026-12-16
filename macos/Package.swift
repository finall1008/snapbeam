// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SnapBeam",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "SnapBeamCore",
            targets: ["SnapBeamCore"]
        ),
        .executable(
            name: "SnapBeamApp",
            targets: ["SnapBeamApp"]
        )
    ],
    targets: [
        .target(
            name: "SnapBeamCore",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .executableTarget(
            name: "SnapBeamApp",
            dependencies: ["SnapBeamCore"],
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .testTarget(
            name: "SnapBeamCoreTests",
            dependencies: ["SnapBeamCore"],
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        )
    ]
)
