// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Shared settings of the modules. The native libraries come from bindings/rust_ffi/build_native_libraries.sh, laid
// out as VARIANT/desktop/PLATFORM/LIBRARY and VARIANT/android/ABI/libwa_flightbox_ffi.so under
// WA_FLIGHTBOX_NATIVE_LIBRARIES_DIR, by default bindings/rust_ffi/build/native.

buildscript {
    // The plugins' resolved versions are locked too (buildscript-gradle.lockfile)
    configurations.classpath {
        resolutionStrategy.activateDependencyLocking()
    }
}

plugins {
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.jvm) apply false
}

val nativeLibrariesDirectory: File =
    System.getenv("WA_FLIGHTBOX_NATIVE_LIBRARIES_DIR")?.takeIf { it.isNotBlank() }?.let { file(it) }
        ?: file("../rust_ffi/build/native")

// The resource directory name of the host in the desktop natives JAR, and the file name of its library (design D10)
val operatingSystemName = System.getProperty("os.name").lowercase()
val architectureName = System.getProperty("os.arch").lowercase()
val hostDesktopPlatform: String = when {
    operatingSystemName.startsWith("windows") -> "windows-x86_64"
    operatingSystemName.startsWith("mac") -> "macos"
    architectureName == "aarch64" || architectureName == "arm64" -> "linux-aarch64"
    else -> "linux-x86_64"
}
val hostDesktopLibraryFileName: String = when (hostDesktopPlatform) {
    "windows-x86_64" -> "wa_flightbox_ffi.dll"
    "macos" -> "libwa_flightbox_ffi.dylib"
    else -> "libwa_flightbox_ffi.so"
}

extra["nativeLibrariesDirectory"] = nativeLibrariesDirectory
extra["hostDesktopPlatform"] = hostDesktopPlatform
extra["hostDesktopLibraryFileName"] = hostDesktopLibraryFileName

allprojects {
    group = "org.witnessangel"
    version = "0.1.0"
}

subprojects {
    dependencyLocking {
        lockAllConfigurations()
    }
}
