// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The Android archive (org.witnessangel:flightbox-android, design D15): the wrapper's classes, compiled from the
// sources of the flightbox module, and the release JNI libraries of arm64-v8a, armeabi-v7a and x86_64 built by
// ports/bindings/native_rust_ffi/build_native_libraries.sh, with the consumer shrinker rules of the JAR. `check` runs
// Android lint (NewApi an error) and checkPackagedLibraries: the archive holds exactly the three libraries, none of
// them a test-support build, and the 64-bit ones are aligned for 16 KB pages (llvm-readelf of NDK r30).
//
// With -Pwa.lintProbe=true, a class calling an API above level 24 is added to the sources, which lint must refuse
// (Java spec, "API level check").

import java.util.zip.ZipFile

plugins {
    alias(libs.plugins.android.library)
}

val nativeLibrariesDirectory = rootProject.extra["nativeLibrariesDirectory"] as File
val androidAbis = listOf("arm64-v8a", "armeabi-v7a", "x86_64")
val sixtyFourBitAbis = listOf("arm64-v8a", "x86_64")
val ndkVersionOfTheBindings = "30.0.16248370"

android {
    namespace = "org.witnessangel.flightbox"
    compileSdk {
        version = release(37)
    }
    ndkVersion = ndkVersionOfTheBindings
    enableKotlin = false

    defaultConfig {
        minSdk = 24
        consumerProguardFiles(rootProject.file("flightbox/src/main/resources/META-INF/proguard/flightbox.pro"))
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    lint {
        error += "NewApi"
        abortOnError = true
        checkDependencies = false
    }
}

androidComponents {
    onVariants { variant ->
        // One source set for the JAR and the archive, never two copies
        variant.sources.java?.addStaticSourceDirectory(rootProject.file("flightbox/src/main/java").absolutePath)
        if (providers.gradleProperty("wa.lintProbe").orNull == "true") {
            variant.sources.java?.addStaticSourceDirectory(file("src/lintProbe/java").absolutePath)
        }
        variant.sources.jniLibs?.addStaticSourceDirectory(nativeLibrariesDirectory.resolve("release/android").absolutePath)
    }
}

dependencies {
    api(libs.jspecify)
}

val llvmReadelf = androidComponents.sdkComponents.ndkDirectory.map { ndk ->
    val prebuilt = ndk.asFile.resolve("toolchains/llvm/prebuilt")
    val host = prebuilt.listFiles()?.firstOrNull { it.isDirectory }
        ?: throw GradleException("no prebuilt LLVM toolchain in $prebuilt")
    host.resolve("bin").listFiles()?.firstOrNull { it.name == "llvm-readelf" || it.name == "llvm-readelf.exe" }
        ?: throw GradleException("no llvm-readelf in $host/bin")
}

val checkPackagedLibraries = tasks.register("checkPackagedLibraries") {
    group = "verification"
    description = "Checks the libraries of the release archive: the three ABIs, no test-support build, 16 KB alignment."
    val aar = layout.buildDirectory.file("outputs/aar/flightbox-android-release.aar")
    dependsOn("bundleReleaseAar")
    inputs.file(aar).withPropertyName("aar")
    val readelf = llvmReadelf
    val processes = providers
    val workDirectory = layout.buildDirectory.dir("tmp/checkPackagedLibraries")
    doLast {
        val failures = mutableListOf<String>()
        val directory = workDirectory.get().asFile
        directory.deleteRecursively()
        directory.mkdirs()
        val libraries = ZipFile(aar.get().asFile).use { zip ->
            val entries = zip.entries().toList()
            val nativeEntries = entries.filter { it.name.endsWith(".so") || it.name.endsWith(".dll") || it.name.endsWith(".dylib") }
            val expected = androidAbis.map { "jni/$it/libwa_flightbox_ffi.so" }.toSet()
            if (nativeEntries.map { it.name }.toSet() != expected) {
                failures.add("native libraries ${nativeEntries.map { it.name }}, expected $expected")
            }
            nativeEntries.associate { entry ->
                val file = directory.resolve(entry.name.replace('/', '_'))
                zip.getInputStream(entry).use { input -> file.outputStream().use { input.copyTo(it) } }
                entry.name to file
            }
        }
        val marker = "WA_FLIGHTBOX_FFI_TEST_SUPPORT_BUILD".toByteArray()
        for ((name, file) in libraries) {
            val bytes = file.readBytes()
            val found = (0..bytes.size - marker.size).any { start -> marker.indices.all { bytes[start + it] == marker[it] } }
            if (found) {
                failures.add("$name is a test-support build (marker string found)")
            }
        }
        for (abi in sixtyFourBitAbis) {
            val file = libraries["jni/$abi/libwa_flightbox_ffi.so"] ?: continue
            val programHeaders = processes.exec {
                commandLine(readelf.get().absolutePath, "-l", "-W", file.absolutePath)
            }.standardOutput.asText.get()
            var loadCount = 0
            var relroCount = 0
            for (line in programHeaders.lines()) {
                val fields = line.trim().split(Regex("\\s+"))
                when (fields.firstOrNull()) {
                    "LOAD" -> {
                        loadCount++
                        if (fields.last().removePrefix("0x").toLong(16) != 16384L) {
                            failures.add("$abi: LOAD segment at ${fields[2]} aligned to ${fields.last()}, not 2**14")
                        }
                    }
                    "GNU_RELRO" -> {
                        relroCount++
                        val end = fields[2].removePrefix("0x").toLong(16) + fields[5].removePrefix("0x").toLong(16)
                        if (end % 16384L != 0L) {
                            failures.add("$abi: GNU_RELRO ends at 0x${end.toString(16)}, not on a 16 KB boundary")
                        }
                    }
                }
            }
            if (loadCount == 0 || relroCount == 0) {
                failures.add("$abi: $loadCount LOAD and $relroCount GNU_RELRO segments")
            }
        }
        if (failures.isNotEmpty()) {
            throw GradleException("Packaged library check failed:\n  " + failures.joinToString("\n  "))
        }
        logger.lifecycle("Packaged libraries checked: ${libraries.keys.sorted().joinToString(", ")}")
    }
}

tasks.named("check") {
    dependsOn(checkPackagedLibraries)
}
