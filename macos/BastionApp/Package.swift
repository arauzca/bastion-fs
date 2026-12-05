// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "BastionApp",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "BastionApp", targets: ["BastionApp"]),
        .executable(name: "bastion-pinentry", targets: ["BastionPinentry"])
    ],
    targets: [
        .target(
            name: "CBastionFFI",
            path: "Sources/CBastionFFI",
            publicHeadersPath: "include"
        ),
        .executableTarget(
            name: "BastionApp",
            dependencies: ["CBastionFFI"],
            path: "Sources/BastionApp",
            linkerSettings: [
                .unsafeFlags([
                    "-L\(Context.packageDirectory)/../../target/release",
                    "-lbastion_ffi"
                ]),
                .linkedFramework("CoreServices"),
                .linkedFramework("CoreFoundation"),
                .linkedFramework("AppKit"),
                .linkedFramework("IOKit"),
                .linkedFramework("CryptoTokenKit")
            ]
        ),
        .executableTarget(
            name: "BastionPinentry",
            path: "Sources/BastionPinentry",
            linkerSettings: [
                .linkedFramework("AppKit")
            ]
        )
    ]
)
