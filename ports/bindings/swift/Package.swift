// swift-tools-version:6.0
// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The Swift layer of the flightbox encryptor (OpenSpec change add-java-swift-flightbox-bindings, design D13 and D15).
//
// On Apple platforms the C module CWAFlightboxFFI is the XCFramework of static libraries made by
// build_xcframework.sh, in its release variant unless WA_FLIGHTBOX_FFI_VARIANT is "test-support", which the tests
// need (deterministic creation and live object counters). On Linux, where this layer is developed and tested but not
// packaged, CWAFlightboxFFI is the system library module of Sources/CWAFlightboxFFI over the committed header, and
// the test target links the test-support static library that build_and_test_swift_bindings.sh places in
// build/native/linux/test-support/.

import PackageDescription

let nativeLibraryVariant = Context.environment["WA_FLIGHTBOX_FFI_VARIANT"] ?? "release"

#if os(Linux)
let nativeLibraryTarget: Target = .systemLibrary(name: "CWAFlightboxFFI", path: "Sources/CWAFlightboxFFI")
#else
let nativeLibraryTarget: Target = .binaryTarget(
    name: "CWAFlightboxFFI",
    path: "build/xcframework/\(nativeLibraryVariant)/CWAFlightboxFFI.xcframework"
)
#endif

let package = Package(
    name: "WAFlightbox",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [
        .library(name: "WAFlightbox", targets: ["WAFlightbox"]),
    ],
    targets: [
        nativeLibraryTarget,
        .target(
            name: "WAFlightbox",
            dependencies: ["CWAFlightboxFFI"],
            resources: [.copy("PrivacyInfo.xcprivacy")],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "WAFlightboxTests",
            dependencies: ["WAFlightbox", "CWAFlightboxFFI"],
            swiftSettings: [
                .swiftLanguageMode(.v6),
                // The declarations of the test-support entry points (header section WA_FFI_TEST_SUPPORT), for the
                // tests only: the WAFlightbox target never sees them
                .unsafeFlags(["-Xcc", "-DWA_FFI_TEST_SUPPORT"]),
            ],
            linkerSettings: [
                .unsafeFlags(
                    ["-L", "\(Context.packageDirectory)/build/native/linux/test-support"],
                    .when(platforms: [.linux])
                ),
            ]
        ),
    ]
)
