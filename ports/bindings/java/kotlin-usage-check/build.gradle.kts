// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Compile-only and run checks of the wrapper from Kotlin (task 4.15), never published:
//   - src/main/kotlin: the Kotlin example of ports/bindings/java/README.md, compiled with warnings as errors, and run
//     by the test task, which writes a cryptainer and its payload file for the decryption check of wacryptolib;
//   - src/compileFailure/kotlin: a call passing a nullable value where the wrapper requires a non-null one, which the
//     task checkNullableArgumentRefused compiles with the same compiler, expecting a nullability error, after
//     compiling the control file next to it successfully.

import java.io.ByteArrayOutputStream

plugins {
    alias(libs.plugins.kotlin.jvm)
}

val nativeLibrariesDirectory = rootProject.extra["nativeLibrariesDirectory"] as File
val hostDesktopPlatform = rootProject.extra["hostDesktopPlatform"] as String
val hostDesktopLibraryFileName = rootProject.extra["hostDesktopLibraryFileName"] as String

kotlin {
    jvmToolchain(21)
    compilerOptions {
        allWarningsAsErrors = true
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11
    }
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 11
}

dependencies {
    implementation(project(":flightbox"))
    testImplementation(libs.junit)
}

tasks.test {
    useJUnit()
    val library = nativeLibrariesDirectory.resolve("release/desktop/$hostDesktopPlatform/$hostDesktopLibraryFileName")
    inputs.file(library).withPropertyName("nativeLibrary")
    systemProperty("org.witnessangel.flightbox.library.path", library.absolutePath)
    systemProperty("wa.flightbox.golden.cases", rootProject.file("../golden_parity_cases/cases.json").absolutePath)
    // The example of the README must be the function compiled here
    val readme = rootProject.file("README.md")
    val example = file("src/main/kotlin/org/witnessangel/flightbox/kotlinusage/ReadmeExample.kt")
    inputs.files(readme, example).withPropertyName("readmeAndExample")
    systemProperty("wa.flightbox.readme", readme.absolutePath)
    systemProperty("wa.flightbox.readme.example", example.absolutePath)
    // Its own subdirectory, emptied by the test, with its manifest.json, as the flightbox module does, declared as an
    // output so that the test runs again when it has been deleted
    System.getenv("WA_BINDING_OUTPUTS_DIR")?.takeIf { it.isNotBlank() }
        ?.let { File(it, "jvm-kotlin-usage-check").absoluteFile }
        ?.let { outputsDirectory ->
            systemProperty("wa.flightbox.binding.outputs.dir", outputsDirectory.path)
            outputs.dir(outputsDirectory).withPropertyName("bindingOutputs")
        }
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    testLogging {
        events("failed", "skipped")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

// The compiler of the Kotlin plugin, run on single files
val compileFailureDirectory = file("src/compileFailure/kotlin")
fun registerKotlinCompilation(name: String, sourceFile: String, expectFailure: Boolean) =
    tasks.register<JavaExec>(name) {
        group = "verification"
        val outputDirectory = layout.buildDirectory.dir("compileFailure/$name")
        val output = ByteArrayOutputStream()
        val compileClasspath = sourceSets.main.get().compileClasspath
        inputs.files(compileClasspath).withPropertyName("compileClasspath")
        inputs.file(compileFailureDirectory.resolve(sourceFile)).withPropertyName("sourceFile")
        classpath = configurations.getByName("kotlinCompilerClasspath")
        mainClass = "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler"
        javaLauncher = javaToolchains.launcherFor { languageVersion = JavaLanguageVersion.of(21) }
        isIgnoreExitValue = true
        standardOutput = output
        errorOutput = output
        argumentProviders.add(CommandLineArgumentProvider {
            listOf(
                "-Werror",
                "-jvm-target", "11",
                // The standard library comes from the compile class path, not from a Kotlin home
                "-no-stdlib",
                "-no-reflect",
                "-classpath", compileClasspath.asPath,
                "-d", outputDirectory.get().asFile.absolutePath,
                compileFailureDirectory.resolve(sourceFile).absolutePath,
            )
        })
        doLast {
            val exitValue = executionResult.get().exitValue
            val text = output.toString(Charsets.UTF_8)
            if (expectFailure) {
                if (exitValue == 0) {
                    throw GradleException("$sourceFile compiled, a nullability error was expected")
                }
                // K2 reports "Argument type mismatch: actual type is 'ByteArray?', but 'ByteArray' was expected."
                if (!Regex("type mismatch.*'ByteArray\\?'", RegexOption.IGNORE_CASE).containsMatchIn(text)) {
                    throw GradleException("$sourceFile failed to compile, but not with the expected nullability error:\n$text")
                }
                logger.lifecycle("$sourceFile refused as expected: " + text.lines().first { it.contains("mismatch", true) })
            } else if (exitValue != 0) {
                throw GradleException("$sourceFile failed to compile:\n$text")
            }
        }
    }

val compileNonNullArgumentControl = registerKotlinCompilation("compileNonNullArgumentControl", "NonNullArgumentControl.kt", false)
val checkNullableArgumentRefused = registerKotlinCompilation("checkNullableArgumentRefused", "NullableArgumentRefused.kt", true)
checkNullableArgumentRefused.configure { dependsOn(compileNonNullArgumentControl) }
tasks.check {
    dependsOn(checkNullableArgumentRefused)
}
