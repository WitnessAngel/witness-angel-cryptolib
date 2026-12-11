// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The Java host tools of the interop suite (design D16): wa_flightbox_test_driver and wa_flightbox_encrypt_file_cli,
// over the wrapper, the test-support module and the test-support native library of the host. `installDist` writes
// their start scripts (and .bat launchers) into build/install/flightbox-host-tools/bin, the directory to list in
// WA_FLIGHTBOX_C_BUILD_DIR. The scripts run the JVM of JAVA_HOME (else `java` of the PATH), Java 11 or later.

plugins {
    application
}

val nativeLibrariesDirectory = rootProject.extra["nativeLibrariesDirectory"] as File
val hostDesktopPlatform = rootProject.extra["hostDesktopPlatform"] as String
val hostDesktopLibraryFileName = rootProject.extra["hostDesktopLibraryFileName"] as String

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

dependencies {
    implementation(project(":flightbox"))
    implementation(project(":flightbox-test-support"))
    testImplementation(libs.junit)
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 11
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
}

// The test-support library of the host, copied next to the JARs of the installation
val testSupportLibrary = nativeLibrariesDirectory.resolve("test-support/desktop/$hostDesktopPlatform/$hostDesktopLibraryFileName")

// -XX:TieredStopAtLevel=1 shortens the start-up of these short runs. JDK 17 and later accept
// --enable-native-access=ALL-UNNAMED, which JDK 24 and later need to load the library without a warning; JDK 11
// ignores it through -XX:+IgnoreUnrecognizedVMOptions
val hostToolJvmOptions = listOf(
    "-XX:TieredStopAtLevel=1",
    "-XX:+IgnoreUnrecognizedVMOptions",
    "--enable-native-access=ALL-UNNAMED",
)

application {
    applicationName = "wa_flightbox_test_driver"
    mainClass = "org.witnessangel.flightbox.hosttools.FlightboxTestDriver"
    applicationDefaultJvmArgs = hostToolJvmOptions
}

// The tools load the library of their lib directory (HostToolNativeLibrary), unless the system property
// org.witnessangel.flightbox.library.path names another one (through JAVA_OPTS)
val encryptFileCliStartScripts = tasks.register<CreateStartScripts>("encryptFileCliStartScripts") {
    applicationName = "wa_flightbox_encrypt_file_cli"
    mainClass = "org.witnessangel.flightbox.hosttools.FlightboxEncryptFileCli"
    outputDir = layout.buildDirectory.dir("encryptFileCliStartScripts").get().asFile
    classpath = tasks.named<CreateStartScripts>("startScripts").get().classpath
    defaultJvmOpts = hostToolJvmOptions
}

distributions {
    main {
        // Not the application name, which would name the installation directory after the driver alone
        distributionBaseName = "flightbox-host-tools"
        contents {
            from(encryptFileCliStartScripts) {
                into("bin")
                filePermissions { unix("rwxr-xr-x") }
            }
            from(testSupportLibrary) {
                into("lib")
            }
        }
    }
}

tasks.named<Sync>("installDist") {
    inputs.file(testSupportLibrary).withPropertyName("testSupportLibrary")
}

// The device profile samples of the Rust library, for a valid profile
val deviceProfileSamples = rootProject.file("../../reimplementations/rust/test_vectors/device_profile_samples.json")

tasks.test {
    useJUnit()
    dependsOn(tasks.named("installDist"))
    inputs.file(deviceProfileSamples).withPropertyName("deviceProfileSamples")
    javaLauncher = javaToolchains.launcherFor { languageVersion = JavaLanguageVersion.of(11) }
    val installation = layout.buildDirectory.dir("install/flightbox-host-tools")
    val javaHome = javaToolchains.launcherFor { languageVersion = JavaLanguageVersion.of(11) }
        .map { it.metadata.installationPath.asFile.absolutePath }
    jvmArgumentProviders.add(CommandLineArgumentProvider {
        listOf(
            "-Dwa.flightbox.host.tools.dir=" + installation.get().asFile.resolve("bin").absolutePath,
            "-Dwa.flightbox.host.tools.java.home=" + javaHome.get(),
            "-Dwa.flightbox.device.profile.samples=" + deviceProfileSamples.absolutePath,
        )
    })
    testLogging {
        events("failed", "skipped")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
