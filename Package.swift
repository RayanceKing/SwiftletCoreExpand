// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "SwiftletCoreExpand",
    platforms: [
        .iOS(.v15),
        .macOS(.v12),
        .tvOS(.v15),
        .visionOS(.v1),
    ],
    products: [
        .library(
            name: "SwiftletCoreExpand",
            targets: ["SwiftletCoreExpand"]
        ),
    ],
    dependencies: [
        // ── Layer‑3/4 Core Engine (single‑direction dependency) ──────
        .package(path: "../SwiftletCore"),

        // ── SwiftNIO Ecosystem ────────────────────────────────────────
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.0.0"),
        .package(url: "https://github.com/apple/swift-nio-ssl.git", from: "2.0.0"),
    ],
    targets: [
        .target(
            name: "SwiftletCoreExpand",
            dependencies: [
                // ── Peer dependency on the L3/L4 core ────────────
                "SwiftletCore",

                // ── NIO primitives ───────────────────────────────
                .product(name: "NIOCore",   package: "swift-nio"),
                .product(name: "NIOPosix",  package: "swift-nio"),
                .product(name: "NIOHTTP1",  package: "swift-nio"),
                .product(name: "NIOSSL",    package: "swift-nio-ssl"),
            ],
            swiftSettings: [
                .enableUpcomingFeature("ApproachableConcurrency"),
            ],
            linkerSettings: [
                // Apple‑platform system frameworks required for
                // cryptographic operations and JavaScript execution.
                .linkedFramework("CryptoKit"),
                .linkedFramework("JavaScriptCore"),
                .linkedFramework("Security"),
                .linkedFramework("Network"),
            ]
        ),
        .testTarget(
            name: "SwiftletCoreExpandTests",
            dependencies: [
                "SwiftletCoreExpand",
                .product(name: "NIOEmbedded", package: "swift-nio"),
            ],
            swiftSettings: [
                .enableUpcomingFeature("ApproachableConcurrency"),
            ]
        ),
    ]
)
