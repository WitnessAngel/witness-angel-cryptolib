// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The desktop natives JAR (org.witnessangel:flightbox-natives-desktop, design D15): the release libraries found
// under WA_FLIGHTBOX_NATIVE_LIBRARIES_DIR (release/desktop/PLATFORM/LIBRARY, by default those built on this host by
// ports/bindings/native_rust_ffi/build_native_libraries.sh), as the resources
// org/witnessangel/flightbox/native/PLATFORM/LIBRARY that the wrapper's loader extracts. The library of the build host
// is required; those of other platforms, built elsewhere, are added when present.

plugins {
    `java-library`
}

val nativeLibrariesDirectory = rootProject.extra["nativeLibrariesDirectory"] as File
val hostDesktopPlatform = rootProject.extra["hostDesktopPlatform"] as String
val hostDesktopLibraryFileName = rootProject.extra["hostDesktopLibraryFileName"] as String

val desktopPlatformLibraries = mapOf(
    "linux-x86_64" to "libwa_flightbox_ffi.so",
    "linux-aarch64" to "libwa_flightbox_ffi.so",
    "macos" to "libwa_flightbox_ffi.dylib",
    "windows-x86_64" to "wa_flightbox_ffi.dll",
)
val releaseDesktopDirectory = nativeLibrariesDirectory.resolve("release/desktop")

tasks.jar {
    archiveBaseName = "flightbox-natives-desktop"
    for ((platform, fileName) in desktopPlatformLibraries) {
        from(releaseDesktopDirectory.resolve(platform)) {
            include(fileName)
            into("org/witnessangel/flightbox/native/$platform")
        }
    }
    val hostLibrary = releaseDesktopDirectory.resolve("$hostDesktopPlatform/$hostDesktopLibraryFileName")
    inputs.file(hostLibrary).withPropertyName("hostLibrary")
    doFirst {
        val found = desktopPlatformLibraries.filter { (platform, fileName) ->
            releaseDesktopDirectory.resolve("$platform/$fileName").isFile
        }.keys
        logger.lifecycle("Desktop natives JAR platforms: ${found.joinToString(", ")}")
    }
}
