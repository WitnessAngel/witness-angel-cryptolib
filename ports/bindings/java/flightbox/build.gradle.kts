// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The wrapper JAR (org.witnessangel:flightbox-java), Java 11 class files, and its JVM tests (task 4.10):
//   test                     JDK 11, the test-support native library
//   testOnJdk25              JDK 25, the test-support native library
//   testUnderCheckJni        JDK 25 with -Xcheck:jni, failing on any JNI warning
//   testWithReleaseLibrary   JDK 11, the release native library: the tests needing the deterministic generator are
//                            skipped, the others run against the release build
// All are part of `check`. The tests of src/portableTest/java also run as Android instrumented tests.

plugins {
    `java-library`
}

val nativeLibrariesDirectory = rootProject.extra["nativeLibrariesDirectory"] as File
val hostDesktopPlatform = rootProject.extra["hostDesktopPlatform"] as String
val hostDesktopLibraryFileName = rootProject.extra["hostDesktopLibraryFileName"] as String

base {
    archivesName = "flightbox-java"
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
    withSourcesJar()
    withJavadocJar()
}

dependencies {
    api(libs.jspecify)
    testImplementation(libs.junit)
    testImplementation(project(":flightbox-test-support"))
}

sourceSets {
    test {
        java.srcDir("src/portableTest/java")
        resources.srcDir(layout.buildDirectory.dir("generated/goldenCaseResources"))
    }
}

// A NativeBridge whose declarations do not match the library, put before the wrapper by a loader test (task 3.3)
val mismatchedNativeBridge: SourceSet = sourceSets.create("mismatchedNativeBridge") {
    compileClasspath += sourceSets.main.get().output
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 11
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
}

tasks.javadoc {
    (options as StandardJavadocDocletOptions).apply {
        addBooleanOption("Xdoclint:all", true)
        addBooleanOption("Werror", true)
        encoding = "UTF-8"
    }
}

// The golden cases, shared with the other bindings, and the device profile samples of the Rust library, as test
// resources
val copyGoldenCases = tasks.register<Sync>("copyGoldenCases") {
    from(rootProject.file("../golden_parity_cases/cases.json")) {
        rename { "golden_cases.json" }
    }
    from(rootProject.file("../../reimplementations/rust/test_vectors/device_profile_samples.json"))
    into(layout.buildDirectory.dir("generated/goldenCaseResources/org/witnessangel/flightbox"))
}
tasks.processTestResources {
    dependsOn(copyGoldenCases)
}

fun desktopLibrary(variant: String): File =
    nativeLibrariesDirectory.resolve("$variant/desktop/$hostDesktopPlatform/$hostDesktopLibraryFileName")

// The desktop natives JAR, for the loader tests (never on the test class path itself)
val desktopNatives: Configuration = configurations.create("desktopNatives") {
    isCanBeConsumed = false
    isTransitive = false
}
dependencies {
    desktopNatives(project(":flightbox-natives-desktop"))
}

val javaToolchains = extensions.getByType<JavaToolchainService>()

fun Test.configureJvmTests(javaVersion: Int, variant: String, checkJni: Boolean) {
    useJUnit()
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    javaLauncher = javaToolchains.launcherFor { languageVersion = JavaLanguageVersion.of(javaVersion) }
    val library = desktopLibrary(variant)
    inputs.file(library).withPropertyName("nativeLibrary")
    inputs.files(desktopNatives).withPropertyName("desktopNatives")
    systemProperty("org.witnessangel.flightbox.library.path", library.absolutePath)
    systemProperty("wa.flightbox.native.variant", variant)
    systemProperty("wa.flightbox.native.library", library.absolutePath)
    // The example of the README must be the method of ReadmeExample, which ReadmeExampleTest runs
    val readme = rootProject.file("README.md")
    val readmeExample = file("src/portableTest/java/org/witnessangel/flightbox/ReadmeExample.java")
    inputs.files(readme, readmeExample).withPropertyName("readmeAndExample")
    systemProperty("wa.flightbox.readme", readme.absolutePath)
    systemProperty("wa.flightbox.readme.example", readmeExample.absolutePath)
    // FlightboxLibrary.getVersion() must be the version of the Gradle build, as well as the one stated by the README
    systemProperty("wa.flightbox.gradle.version", project.version.toString())
    val launcher = javaLauncher
    val nativesJar = desktopNatives
    val testRuntimeClasspath = sourceSets.test.get().runtimeClasspath
    val mismatchedClasses = mismatchedNativeBridge.output.classesDirs
    dependsOn(mismatchedNativeBridge.classesTaskName)
    jvmArgumentProviders.add(CommandLineArgumentProvider {
        listOf(
            "-Dwa.flightbox.java.executable=" + launcher.get().executablePath.asFile.absolutePath,
            "-Dwa.flightbox.desktop.natives.jar=" + nativesJar.singleFile.absolutePath,
            "-Dwa.flightbox.test.classpath=" + testRuntimeClasspath.asPath,
            "-Dwa.flightbox.mismatched.classes=" + mismatchedClasses.asPath,
        )
    })
    // The cryptainers made with platform randomness, for ports/bindings/tests/test_binding_outputs_decryption.py: one
    // subdirectory with its manifest.json per test task, declared as an output so that the tests run again when it
    // has been deleted
    System.getenv("WA_BINDING_OUTPUTS_DIR")?.takeIf { it.isNotBlank() && !checkJni }
        ?.let { File(it, "jvm-$name").absoluteFile }
        ?.let { outputsDirectory ->
            systemProperty("wa.flightbox.binding.outputs.dir", outputsDirectory.path)
            outputs.dir(outputsDirectory).withPropertyName("bindingOutputs")
        }
    maxHeapSize = "1g"
    if (javaVersion >= 17) {
        jvmArgs("--enable-native-access=ALL-UNNAMED")
    }
    if (checkJni) {
        // The JVM prints the -Xcheck:jni warnings on its own standard output, not through System.out: they are
        // copied, with all the VM output, into a log file scanned once the tests have run
        val vmOutputLog = layout.buildDirectory.file("check-jni/$name-vm-output.log").get().asFile
        jvmArgs(
            "-Xcheck:jni",
            "-XX:+UnlockDiagnosticVMOptions",
            "-XX:+LogVMOutput",
            "-XX:LogFile=" + vmOutputLog.absolutePath,
        )
        doFirst {
            vmOutputLog.parentFile.mkdirs()
            vmOutputLog.delete()
        }
        doLast {
            check(vmOutputLog.isFile) { "no VM output log at $vmOutputLog" }
            val log = vmOutputLog.readText()
            check(log.contains("<tty")) { "the VM output log $vmOutputLog has no tty section" }
            val warnings = log.lineSequence()
                .filter {
                    it.contains("WARNING in native method") || it.contains("FATAL ERROR in native method") ||
                        it.contains("WARNING: JNI local refs")
                }
                .toList()
            if (warnings.isNotEmpty()) {
                throw GradleException(
                    "-Xcheck:jni reported ${warnings.size} warnings (see $vmOutputLog):\n" + warnings.joinToString("\n"))
            }
            logger.lifecycle("-Xcheck:jni: no warning in $vmOutputLog (${log.length} characters)")
        }
    }
    testLogging {
        events("failed", "skipped")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
        showStandardStreams = false
    }
    reports.html.outputLocation = layout.buildDirectory.dir("reports/tests/$name")
    reports.junitXml.outputLocation = layout.buildDirectory.dir("test-results/$name")
}

tasks.test {
    configureJvmTests(11, "test-support", checkJni = false)
}
val testOnJdk25 = tasks.register<Test>("testOnJdk25") {
    description = "Runs the JVM tests on JDK 25 against the test-support native library."
    group = "verification"
    configureJvmTests(25, "test-support", checkJni = false)
}
val testUnderCheckJni = tasks.register<Test>("testUnderCheckJni") {
    description = "Runs the JVM tests on JDK 25 with -Xcheck:jni, failing on any JNI warning."
    group = "verification"
    configureJvmTests(25, "test-support", checkJni = true)
}
val testWithReleaseLibrary = tasks.register<Test>("testWithReleaseLibrary") {
    description = "Runs the JVM tests not needing the deterministic generator against the release native library."
    group = "verification"
    configureJvmTests(11, "release", checkJni = false)
}
tasks.check {
    dependsOn(testOnJdk25, testUnderCheckJni, testWithReleaseLibrary)
}

// The benchmark of task 4.12, against the release library, not part of `check`; -Pwa.benchmark.jdk=11 runs it on
// another JDK than 25, and -Pwa.benchmark.library=FILE against another native library
tasks.register<JavaExec>("benchmarkChunkEncryption") {
    description = "Benchmarks chunk encryption through the wrapper (byte[] and direct ByteBuffer chunks)."
    group = "verification"
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass = "org.witnessangel.flightbox.ChunkEncryptionBenchmark"
    val javaVersion = providers.gradleProperty("wa.benchmark.jdk").map { it.toInt() }.getOrElse(25)
    javaLauncher = javaToolchains.launcherFor { languageVersion = JavaLanguageVersion.of(javaVersion) }
    val library = providers.gradleProperty("wa.benchmark.library").map { file(it) }.getOrElse(desktopLibrary("release"))
    systemProperty("org.witnessangel.flightbox.library.path", library.absolutePath)
    maxHeapSize = "1g"
    if (javaVersion >= 17) {
        jvmArgs("--enable-native-access=ALL-UNNAMED")
    }
}

// The class files of the JAR are Java 11 (major version 55): checked by a test reading every class of the JAR
tasks.withType<Test>().configureEach {
    dependsOn(tasks.jar)
    val wrapperJar = tasks.jar.flatMap { it.archiveFile }
    jvmArgumentProviders.add(CommandLineArgumentProvider {
        listOf("-Dwa.flightbox.wrapper.jar=" + wrapperJar.get().asFile.absolutePath)
    })
}
