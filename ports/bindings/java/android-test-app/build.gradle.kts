// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The Android test app (task 4.13), never published:
//   - debug: the wrapper JAR, the test-support module and the test-support JNI libraries, under the instrumented
//     tests (connectedDebugAndroidTest): the portable tests of the flightbox module (golden cases, lifecycle,
//     metadata, files), and the outputs written with a manifest.json for the decryption check of wacryptolib;
//   - release: the flightbox-android archive alone (release libraries), shrunk and obfuscated by R8 with no rule of
//     its own besides the defaults of the Android plugin; its activity creates a cryptainer, triggers a profile
//     error and logs both, which the build script checks on the emulator (Java spec, "Shrunk app").

import java.util.Base64

plugins {
    alias(libs.plugins.android.application)
}

val nativeLibrariesDirectory = rootProject.extra["nativeLibrariesDirectory"] as File

android {
    namespace = "org.witnessangel.flightbox.testapp"
    compileSdk {
        version = release(37)
    }
    ndkVersion = "30.0.16248370"
    enableKotlin = false

    defaultConfig {
        applicationId = "org.witnessangel.flightbox.testapp"
        minSdk = 24
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
            // Installed on the emulator only
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    packaging {
        jniLibs {
            // Uncompressed and page-aligned in the APK, as 16 KB page devices need
            useLegacyPackaging = false
        }
    }
}

// The device profile of the release activity: that of the golden case synthetic_all_payload_algos
val generatedAssetsDirectory = layout.buildDirectory.dir("generated/testAppAssets")
val generateTestAppAssets = tasks.register("generateTestAppAssets") {
    val casesFile = rootProject.file("../golden_parity_cases/cases.json")
    inputs.file(casesFile)
    outputs.dir(generatedAssetsDirectory)
    doLast {
        val text = casesFile.readText()
        val start = text.indexOf("\"name\": \"synthetic_all_payload_algos/")
        val match = Regex("\"profile_cbor_base64\": \"([^\"]+)\"").find(text, start)
            ?: throw GradleException("no synthetic_all_payload_algos profile in $casesFile")
        val directory = generatedAssetsDirectory.get().asFile
        directory.mkdirs()
        directory.resolve("synthetic_all_payload_algos.cbor").writeBytes(Base64.getDecoder().decode(match.groupValues[1]))
    }
}
tasks.named("preBuild") {
    dependsOn(generateTestAppAssets)
}

val goldenCaseResources = layout.buildDirectory.dir("generated/goldenCaseResources")
val copyGoldenCases = tasks.register<Sync>("copyGoldenCases") {
    from(rootProject.file("../golden_parity_cases/cases.json")) {
        rename { "golden_cases.json" }
    }
    // As in the flightbox module: the portable tests read the device profile samples of the Rust library too
    from(rootProject.file("../../reimplementations/rust/test_vectors/device_profile_samples.json"))
    into(goldenCaseResources.map { it.dir("org/witnessangel/flightbox") })
}
tasks.named("preBuild") {
    dependsOn(copyGoldenCases)
}

androidComponents {
    onVariants { variant ->
        variant.sources.assets?.addStaticSourceDirectory(generatedAssetsDirectory.get().asFile.absolutePath)
        if (variant.buildType == "debug") {
            variant.sources.jniLibs?.addStaticSourceDirectory(
                nativeLibrariesDirectory.resolve("test-support/android").absolutePath)
            variant.androidTest?.sources?.java?.addStaticSourceDirectory(
                rootProject.file("flightbox/src/portableTest/java").absolutePath)
            variant.androidTest?.sources?.resources?.addStaticSourceDirectory(goldenCaseResources.get().asFile.absolutePath)
        }
    }
}

dependencies {
    debugImplementation(project(":flightbox"))
    debugImplementation(project(":flightbox-test-support"))
    releaseImplementation(project(":flightbox-android"))
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.junit)
}
