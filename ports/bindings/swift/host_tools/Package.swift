// swift-tools-version:6.0
// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The host command-line tools over the Swift layer WAFlightbox (OpenSpec change add-swift-flightbox-cli), for macOS and
// Linux. A package of its own, so that apps depending on WAFlightbox get neither its products nor its Xcode schemes.
//
// The tools call one test-support function of the native library (design D2): build this package with
// WA_FLIGHTBOX_FFI_VARIANT=test-support, which the manifest of WAFlightbox reads, after
// build_and_test_swift_bindings.sh or build_xcframework.sh has made that variant.

import PackageDescription

let toolSettings: [SwiftSetting] = [.swiftLanguageMode(.v6)]
// The static library that build_and_test_swift_bindings.sh makes on Linux
let linuxLibrarySettings: [LinkerSetting] = [
    .unsafeFlags(["-L", "\(Context.packageDirectory)/../build/native/linux/test-support"], .when(platforms: [.linux])),
]

let package = Package(
    name: "WAFlightboxHostTools",
    platforms: [.macOS(.v12)],
    dependencies: [
        .package(name: "WAFlightbox", path: ".."),
    ],
    targets: [
        .target(
            name: "FlightboxHostTools",
            dependencies: [.product(name: "WAFlightbox", package: "WAFlightbox")],
            // The declarations of the test-support entry points of the C header
            swiftSettings: toolSettings + [.unsafeFlags(["-Xcc", "-DWA_FFI_TEST_SUPPORT"])]
        ),
        .executableTarget(
            name: "wa_flightbox_encrypt_file_cli",
            dependencies: ["FlightboxHostTools"],
            swiftSettings: toolSettings,
            linkerSettings: linuxLibrarySettings
        ),
        .executableTarget(
            name: "wa_flightbox_test_driver",
            dependencies: ["FlightboxHostTools"],
            swiftSettings: toolSettings,
            linkerSettings: linuxLibrarySettings
        ),
        .testTarget(
            name: "FlightboxHostToolsTests",
            dependencies: ["FlightboxHostTools"],
            swiftSettings: toolSettings,
            linkerSettings: linuxLibrarySettings
        ),
    ]
)
