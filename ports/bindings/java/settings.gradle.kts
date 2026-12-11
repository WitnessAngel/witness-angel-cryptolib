// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The Java bindings of the Rust flightbox encryptor (OpenSpec change add-java-swift-flightbox-bindings, design D6).
// The Android modules are included only when an Android SDK is found (ANDROID_HOME, ANDROID_SDK_ROOT or the sdk.dir
// of local.properties), so that the JVM modules build on machines without one.

pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
    }
}

rootProject.name = "flightbox-java-bindings"

include("flightbox")
include("flightbox-natives-desktop")
include("flightbox-test-support")
include("flightbox-host-tools")
include("kotlin-usage-check")

fun androidSdkDirectory(): File? {
    val localProperties = file("local.properties")
    if (localProperties.isFile) {
        val properties = java.util.Properties()
        localProperties.inputStream().use { properties.load(it) }
        properties.getProperty("sdk.dir")?.let { return file(it) }
    }
    for (name in listOf("ANDROID_HOME", "ANDROID_SDK_ROOT")) {
        System.getenv(name)?.takeIf { it.isNotBlank() }?.let { return file(it) }
    }
    return null
}

val androidSdk = androidSdkDirectory()
if (androidSdk != null && androidSdk.isDirectory) {
    include("flightbox-android")
    include("android-test-app")
} else {
    logger.lifecycle("No Android SDK found (ANDROID_HOME, ANDROID_SDK_ROOT, local.properties): Android modules skipped")
}
