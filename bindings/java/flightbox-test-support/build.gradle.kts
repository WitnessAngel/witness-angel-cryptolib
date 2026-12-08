// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Test builds only (design D8): the natives of NativeTestSupportBridge, which only a native library built with the
// cargo feature test-support registers, and FlightboxTestSupport over them (deterministic creation, live object
// counts, scratch buffer state, panic, metadata decoding). Its classes are in the wrapper's package, to reach the
// package-private handles, and are never part of a release JAR or AAR.

plugins {
    `java-library`
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

dependencies {
    // The wrapper is provided by whoever uses this module: the JAR on the JVM, the AAR or JAR in the test app
    compileOnly(project(":flightbox"))
    compileOnly(libs.jspecify)
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 11
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
}
